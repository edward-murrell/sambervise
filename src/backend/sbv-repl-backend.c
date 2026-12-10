#include "sbv-repl-backend.h"
#include "sbv-dn.h"
#include "../sbv-error.h"

#include <ldap.h>
#include <lber.h>
#include <string.h>

void
sbv_repl_status_free (SbvReplStatus *status)
{
  if (!status) return;
  g_free (status->dc_name);
  g_free (status->site);
  g_clear_pointer (&status->links, g_ptr_array_unref);
  g_free (status);
}

/* Returns the values of `attr` on `entry` as a GStrv. Caller frees. */
static char **
values (LDAP *ld, LDAPMessage *entry, const char *attr)
{
  struct berval **bv = ldap_get_values_len (ld, entry, attr);
  int             n  = bv ? ldap_count_values_len (bv) : 0;
  char          **v  = g_new0 (char *, n + 1);
  for (int i = 0; i < n; i++) v[i] = g_strndup (bv[i]->bv_val, bv[i]->bv_len);
  ldap_value_free_len (bv);
  return v;
}

/* Returns the site name in an NTDS Settings DN:
 * CN=NTDS Settings,CN=<server>,CN=Servers,CN=<site>,CN=Sites,... Caller
 * frees. NULL when the DN isn't shaped like that. */
static char *
site_of (const char *ntds_dn)
{
  char *server = NULL, *servers = NULL, *site = NULL, *name = NULL;
  if (sbv_dn_split (ntds_dn, NULL, &server)
      && sbv_dn_split (server, NULL, &servers)
      && sbv_dn_split (servers, NULL, &site))
    name = sbv_dn_rdn_value (site);
  g_free (server);
  g_free (servers);
  g_free (site);
  return name;
}

/* Fills `names` with NTDS Settings objectGUID → "<site>\<server>" for
 * every DC under the Configuration partition. Returns the DC count. */
static guint
map_dcs (LDAP *ld, const char *config, GHashTable *names)
{
  char          *base    = g_strdup_printf ("CN=Sites,%s", config);
  char          *attrs[] = { (char *) "objectGUID", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;
  guint          n       = 0;

  if (ldap_search_ext_s (ld, base, LDAP_SCOPE_SUBTREE, "(objectClass=nTDSDSA)",
                         attrs, 0, NULL, NULL, &tv, 0, &res) == LDAP_SUCCESS) {
    for (LDAPMessage *e = ldap_first_entry (ld, res); e; e = ldap_next_entry (ld, e)) {
      struct berval **bv = ldap_get_values_len (ld, e, "objectGUID");
      char           *dn = ldap_get_dn (ld, e);
      if (bv && bv[0] && bv[0]->bv_len == 16 && dn) {
        char *server_dn = NULL;
        sbv_dn_split (dn, NULL, &server_dn);
        char *server = server_dn ? sbv_dn_rdn_value (server_dn) : NULL;
        char *site   = site_of (dn);
        g_hash_table_insert (names,
                             sbv_guid_to_string ((const guint8 *) bv[0]->bv_val),
                             site ? g_strdup_printf ("%s\\%s", site, server)
                                  : g_strdup (server ? server : dn));
        g_free (server_dn);
        g_free (server);
        g_free (site);
        n++;
      }
      ldap_value_free_len (bv);
      ldap_memfree (dn);
    }
  }
  if (res) ldap_msgfree (res);
  g_free (base);
  return n;
}

/* Adds the links in `attr` (repsFrom or repsTo) on the partition head
 * `nc` to `links`. */
static void
read_links (LDAP *ld, const char *nc, const char *attr, GHashTable *names,
            GPtrArray *links)
{
  char          *attrs[] = { (char *) attr, NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;

  if (ldap_search_ext_s (ld, nc, LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                         NULL, NULL, &tv, 1, &res) == LDAP_SUCCESS) {
    LDAPMessage *e = ldap_first_entry (ld, res);
    struct berval **bv = e ? ldap_get_values_len (ld, e, attr) : NULL;
    for (int i = 0; bv && bv[i]; i++) {
      SbvReplLink *l = sbv_repl_link_parse ((const guint8 *) bv[i]->bv_val, bv[i]->bv_len,
                                            g_str_equal (attr, "repsFrom"));
      if (!l) continue;
      const char *name = g_hash_table_lookup (names, l->partner_guid);
      l->nc           = g_strdup (nc);
      l->partner_name = g_strdup (name ? name : l->partner_dns ? l->partner_dns
                                                               : l->partner_guid);
      g_ptr_array_add (links, l);
    }
    ldap_value_free_len (bv);
  }
  if (res) ldap_msgfree (res);
}

/* Worker: reads the root DSE, maps DC GUIDs to names, then reads every
 * partition's links. Runs on a GTask thread. */
static void
status_thread (GTask *task, gpointer source, gpointer task_data,
               GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  (void) task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  char          *attrs[] = { (char *) "dnsHostName", (char *) "namingContexts",
                             (char *) "dsServiceName",
                             (char *) "configurationNamingContext", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;
  int rc = ldap_search_ext_s (ld, "", LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                              NULL, NULL, &tv, 1, &res);
  LDAPMessage *e = rc == LDAP_SUCCESS ? ldap_first_entry (ld, res) : NULL;
  if (!e) {
    if (res) ldap_msgfree (res);
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Couldn't read the DC's root DSE: %s", ldap_err2string (rc));
    return;
  }

  char **host    = values (ld, e, "dnsHostName");
  char **ncs     = values (ld, e, "namingContexts");
  char **service = values (ld, e, "dsServiceName");
  char **config  = values (ld, e, "configurationNamingContext");
  ldap_msgfree (res);

  SbvReplStatus *st    = g_new0 (SbvReplStatus, 1);
  GHashTable    *names = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  st->dc_name  = g_strdup (host[0]);
  st->site     = service[0] ? site_of (service[0]) : NULL;
  st->dc_count = config[0] ? map_dcs (ld, config[0], names) : 0;
  st->links    = g_ptr_array_new_with_free_func ((GDestroyNotify) sbv_repl_link_free);
  for (guint i = 0; ncs[i]; i++) {
    read_links (ld, ncs[i], "repsFrom", names, st->links);
    read_links (ld, ncs[i], "repsTo",   names, st->links);
  }
  sbv_connection_release_ldap (conn);

  g_ptr_array_sort (st->links, sbv_repl_link_compare);
  g_hash_table_unref (names);
  g_strfreev (host);
  g_strfreev (ncs);
  g_strfreev (service);
  g_strfreev (config);
  g_task_return_pointer (task, st, (GDestroyNotify) sbv_repl_status_free);
}

void
sbv_repl_status_async (SbvConnection *conn, GCancellable *cancellable,
                       GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_run_in_thread (task, status_thread);
  g_object_unref (task);
}

SbvReplStatus *
sbv_repl_status_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}
