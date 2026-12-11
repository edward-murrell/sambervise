#include "sbv-groups-backend.h"
#include "../model/sbv-attr-format.h"
#include "../model/sbv-idmap-record.h"
#include "../sbv-error.h"
#include "sbv-dn.h"
#include "sbv-idmap-hints.h"

#include <ldap.h>
#include <lber.h>
#include <sys/time.h>
#include <string.h>

/* ── List groups ────────────────────────────────────────────────────────── */

static void
list_thread (GTask *task, gpointer source, gpointer task_data,
             GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  (void) task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION,
                             "Not connected");
    return;
  }

  const char *base   = sbv_connection_get_base_dn (conn);
  const char *filter = "(objectClass=group)";
  const char *attrs[] = {
    "distinguishedName", "sAMAccountName", "cn",
    "description", "groupType", "member",
    "mail", "displayName", "proxyAddresses",
    /* RFC2307 / POSIX */
    "gidNumber", "memberUid",
    "objectSid",
    NULL
  };

  LDAPMessage *result = NULL;
  struct timeval tv = { 30, 0 };

  int rc = ldap_search_ext_s (ld, base, LDAP_SCOPE_SUBTREE,
                               filter, (char **) attrs, 0,
                               NULL, NULL, &tv, LDAP_NO_LIMIT, &result);
  if (rc != LDAP_SUCCESS) {
    sbv_connection_release_ldap (conn);
    if (result) ldap_msgfree (result);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Search failed: %s", ldap_err2string (rc));
    return;
  }

  GListStore *store = g_list_store_new (SBV_TYPE_GROUP);

  for (LDAPMessage *entry = ldap_first_entry (ld, result);
       entry != NULL;
       entry = ldap_next_entry (ld, entry))
    {
      SbvGroup *group = sbv_group_new ();
      struct berval **bv;

#define GET_STR(attr, setter) \
      bv = ldap_get_values_len (ld, entry, (attr)); \
      if (bv && bv[0]) setter (group, bv[0]->bv_val); \
      ldap_value_free_len (bv);

      GET_STR ("distinguishedName", sbv_group_set_dn)
      GET_STR ("sAMAccountName",    sbv_group_set_sam)
      GET_STR ("cn",                sbv_group_set_display_name)
      GET_STR ("description",       sbv_group_set_description)
      GET_STR ("mail",              sbv_group_set_mail)
      GET_STR ("displayName",       sbv_group_set_mail_display_name)

#undef GET_STR

      bv = ldap_get_values_len (ld, entry, "groupType");
      if (bv && bv[0])
        sbv_group_set_group_type (group, (gint32) strtol (bv[0]->bv_val, NULL, 10));
      ldap_value_free_len (bv);

      /* member is a multi-value attribute; copy to GStrv */
      bv = ldap_get_values_len (ld, entry, "member");
      if (bv) {
        int count = ldap_count_values_len (bv);
        char **members = g_new0 (char *, count + 1);
        for (int i = 0; i < count; i++)
          members[i] = g_strndup (bv[i]->bv_val, bv[i]->bv_len);
        sbv_group_set_members (group, members);
        ldap_value_free_len (bv);
      }

      bv = ldap_get_values_len (ld, entry, "proxyAddresses");
      if (bv) {
        int count = ldap_count_values_len (bv);
        char **proxies = g_new0 (char *, count + 1);
        for (int i = 0; i < count; i++)
          proxies[i] = g_strndup (bv[i]->bv_val, bv[i]->bv_len);
        sbv_group_set_proxy_addresses (group, proxies);
        ldap_value_free_len (bv);
      }

      /* RFC2307 / POSIX attributes */
      bv = ldap_get_values_len (ld, entry, "gidNumber");
      if (bv && bv[0])
        sbv_group_set_gid_number (group, (gint) strtol (bv[0]->bv_val, NULL, 10));
      ldap_value_free_len (bv);

      /* Parse the RID (last 4 bytes of objectSid, little-endian) so the UI
       * can recognise well-known built-in groups (Domain Admins = 512,
       * Schema Admins = 518, Enterprise Admins = 519, etc.). */
      bv = ldap_get_values_len (ld, entry, "objectSid");
      if (bv && bv[0])
        sbv_group_set_rid (group, sbv_sid_rid ((const guchar *) bv[0]->bv_val,
                                               bv[0]->bv_len));
      ldap_value_free_len (bv);

      bv = ldap_get_values_len (ld, entry, "memberUid");
      if (bv) {
        int count = ldap_count_values_len (bv);
        char **uids = g_new0 (char *, count + 1);
        for (int i = 0; i < count; i++)
          uids[i] = g_strndup (bv[i]->bv_val, bv[i]->bv_len);
        sbv_group_set_member_uid (group, uids);
        ldap_value_free_len (bv);
      }

      /* Collect all raw LDAP attributes for display */
      {
        GHashTable *raw = g_hash_table_new_full (g_str_hash, g_str_equal,
                                                  g_free, (GDestroyNotify) g_strfreev);
        BerElement *ber2 = NULL;
        char *aname;
        for (aname = ldap_first_attribute (ld, entry, &ber2);
             aname != NULL;
             aname = ldap_next_attribute (ld, entry, ber2))
        {
          struct berval **av = ldap_get_values_len (ld, entry, aname);
          if (av) {
            int cnt = ldap_count_values_len (av);
            char **sv = g_new0 (char *, cnt + 1);
            for (int j = 0; j < cnt; j++) {
              sv[j] = sbv_attr_value_text (aname, (const guint8 *) av[j]->bv_val,
                                  av[j]->bv_len);
            }
            g_hash_table_insert (raw, g_strdup (aname), sv);
            ldap_value_free_len (av);
          }
          ldap_memfree (aname);
        }
        if (ber2) ber_free (ber2, 0);
        sbv_group_set_ldap_attrs (group, raw);
      }

      g_list_store_append (store, group);
      g_object_unref (group);
    }

  ldap_msgfree (result);
  sbv_connection_release_ldap (conn);

  g_task_return_pointer (task, store, g_object_unref);
}

void
sbv_groups_list_async (SbvConnection       *conn,
                        GCancellable        *cancellable,
                        GAsyncReadyCallback  callback,
                        gpointer             user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_run_in_thread (task, list_thread);
  g_object_unref (task);
}

GListStore *
sbv_groups_list_finish (SbvConnection *conn,
                         GAsyncResult  *result,
                         GError       **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}

/* ── Shared member-modify helper ────────────────────────────────────────── */

typedef struct {
  char *group_dn;
  char *member_dn;
  int   ldap_op; /* LDAP_MOD_ADD or LDAP_MOD_DELETE */
} MemberData;

static void
member_data_free (MemberData *d)
{
  g_free (d->group_dn);
  g_free (d->member_dn);
  g_free (d);
}

static void
modify_member_thread (GTask *task, gpointer source, gpointer task_data,
                      GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  MemberData    *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION,
                             "Not connected");
    return;
  }

  char *vals[]    = { d->member_dn, NULL };
  LDAPMod mod     = { d->ldap_op, "member", { .modv_strvals = vals } };
  LDAPMod *mods[] = { &mod, NULL };

  int rc = ldap_modify_ext_s (ld, d->group_dn, mods, NULL, NULL);
  sbv_connection_release_ldap (conn);

  if (rc != LDAP_SUCCESS)
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Modify failed: %s", ldap_err2string (rc));
  else
    g_task_return_boolean (task, TRUE);
}

/* ── Add member ─────────────────────────────────────────────────────────── */

void
sbv_groups_add_member_async (SbvConnection       *conn,
                              SbvGroup            *group,
                              const char          *member_dn,
                              GCancellable        *cancellable,
                              GAsyncReadyCallback  callback,
                              gpointer             user_data)
{
  MemberData *d  = g_new0 (MemberData, 1);
  d->group_dn    = g_strdup (sbv_group_get_dn (group));
  d->member_dn   = g_strdup (member_dn);
  d->ldap_op     = LDAP_MOD_ADD;

  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) member_data_free);
  g_task_run_in_thread (task, modify_member_thread);
  g_object_unref (task);
}

gboolean
sbv_groups_add_member_finish (SbvConnection *conn,
                               GAsyncResult  *result,
                               GError       **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ── Remove member ──────────────────────────────────────────────────────── */

void
sbv_groups_remove_member_async (SbvConnection       *conn,
                                 SbvGroup            *group,
                                 const char          *member_dn,
                                 GCancellable        *cancellable,
                                 GAsyncReadyCallback  callback,
                                 gpointer             user_data)
{
  MemberData *d = g_new0 (MemberData, 1);
  d->group_dn   = g_strdup (sbv_group_get_dn (group));
  d->member_dn  = g_strdup (member_dn);
  d->ldap_op    = LDAP_MOD_DELETE;

  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) member_data_free);
  g_task_run_in_thread (task, modify_member_thread);
  g_object_unref (task);
}

gboolean
sbv_groups_remove_member_finish (SbvConnection *conn,
                                  GAsyncResult  *result,
                                  GError       **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ── Set Unix / RFC2307 attributes ─────────────────────────────────────── */

typedef struct {
  SbvConnection *conn;
  char          *dn;
  gint           gid_number;
} GroupUnixData;

static void
group_unix_data_free (GroupUnixData *d)
{
  g_free (d->dn);
  g_free (d);
}

static void
set_group_unix_thread (GTask *task, gpointer source, gpointer task_data,
                        GCancellable *cancellable)
{
  (void) cancellable;
  GroupUnixData *d    = task_data;
  SbvConnection *conn = SBV_CONNECTION (source);
  LDAP          *ld   = sbv_connection_acquire_ldap (conn);

  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION,
                             "Not connected");
    return;
  }

  LDAPMod  mod;
  LDAPMod *mods[2] = { &mod, NULL };
  char     gid_buf[32];
  char    *vals[2]  = { gid_buf, NULL };

  memset (&mod, 0, sizeof mod);
  mod.mod_op   = LDAP_MOD_REPLACE;
  mod.mod_type = "gidNumber";
  if (d->gid_number >= 0) {
    g_snprintf (gid_buf, sizeof gid_buf, "%d", d->gid_number);
    mod.mod_values = vals;
  }

  int rc = ldap_modify_ext_s (ld, d->dn, mods, NULL, NULL);
  if (rc == LDAP_SUCCESS && d->gid_number >= 0)
    sbv_idmap_hints_raise_next_locked (ld, sbv_connection_get_base_dn (conn),
                                       "msSFU30MaxGidNumber", d->gid_number);
  sbv_connection_release_ldap (conn);

  if (rc != LDAP_SUCCESS)
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Failed to set Unix attributes: %s",
                             ldap_err2string (rc));
  else
    g_task_return_boolean (task, TRUE);
}

void
sbv_groups_set_unix_attrs_async (SbvConnection       *conn,
                                  SbvGroup            *group,
                                  gint                 gid_number,
                                  GCancellable        *cancellable,
                                  GAsyncReadyCallback  callback,
                                  gpointer             user_data)
{
  GroupUnixData *d = g_new0 (GroupUnixData, 1);
  d->conn       = conn;
  d->dn         = g_strdup (sbv_group_get_dn (group));
  d->gid_number = gid_number;

  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) group_unix_data_free);
  g_task_run_in_thread (task, set_group_unix_thread);
  g_object_unref (task);
}

gboolean
sbv_groups_set_unix_attrs_finish (SbvConnection *conn,
                                   GAsyncResult  *result,
                                   GError       **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ── Mail attributes ────────────────────────────────────────────────────── */

typedef struct {
  char  *dn;
  char  *mail;
  char  *display_name;
  char **proxies;
} GroupMailData;

/* Frees a mail update payload. */
static void
group_mail_data_free (GroupMailData *d)
{
  g_free (d->dn);
  g_free (d->mail);
  g_free (d->display_name);
  g_strfreev (d->proxies);
  g_free (d);
}

/* Fills `mod` to replace `attr` with `value`, or to clear it when
 * `value` is NULL or empty. `vals` must hold two pointers. */
static LDAPMod *
replace_one (LDAPMod *mod, char **vals, const char *attr, char *value)
{
  vals[0] = (value && *value) ? value : NULL;
  vals[1] = NULL;
  mod->mod_op     = LDAP_MOD_REPLACE;
  mod->mod_type   = (char *) attr;
  mod->mod_values = vals[0] ? vals : NULL;
  return mod;
}

/* Looks for another object that already has `address` as its mail or
 * as an SMTP proxy address. Returns that object's DN, or NULL when there
 * is none or the search fails. Caller frees. */
static char *
address_owner (LDAP *ld, const char *base, const char *self_dn, const char *address)
{
  char          *esc     = sbv_ldap_filter_escape (address);
  char          *filter  = g_strdup_printf ("(|(mail=%s)(proxyAddresses=smtp:%s))", esc, esc);
  char          *attrs[] = { (char *) "1.1", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;
  char          *owner   = NULL;

  if (ldap_search_ext_s (ld, base, LDAP_SCOPE_SUBTREE, filter, attrs, 0,
                         NULL, NULL, &tv, 0, &res) == LDAP_SUCCESS) {
    for (LDAPMessage *e = ldap_first_entry (ld, res); e && !owner; e = ldap_next_entry (ld, e)) {
      char *dn = ldap_get_dn (ld, e);
      if (dn && !sbv_dn_equal (dn, self_dn)) owner = g_strdup (dn);
      ldap_memfree (dn);
    }
  }
  if (res) ldap_msgfree (res);
  g_free (filter);
  g_free (esc);
  return owner;
}

/* Checks Email and every SMTP proxy address against the rest of the
 * domain. Returns an error naming the first clash, or NULL. */
static GError *
check_address_clash (LDAP *ld, const char *base, GroupMailData *d)
{
  GPtrArray *addrs = g_ptr_array_new ();
  if (d->mail && *d->mail) g_ptr_array_add (addrs, d->mail);
  for (guint i = 0; d->proxies && d->proxies[i]; i++)
    if (g_ascii_strncasecmp (d->proxies[i], "smtp:", 5) == 0)
      g_ptr_array_add (addrs, d->proxies[i] + 5);

  GError *err = NULL;
  for (guint i = 0; i < addrs->len && !err; i++) {
    const char *a     = g_ptr_array_index (addrs, i);
    char       *owner = address_owner (ld, base, d->dn, a);
    if (owner) {
      char *name = sbv_dn_rdn_value (owner);
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                         "%s already uses %s. Each address can belong to one object only.",
                         name ? name : owner, a);
      g_free (name);
      g_free (owner);
    }
  }
  g_ptr_array_unref (addrs);
  return err;
}

/* Worker: checks the addresses aren't in use elsewhere, then replaces
 * mail, displayName and proxyAddresses in one modify. Runs on a GTask
 * thread. */
static void
set_group_mail_thread (GTask *task, gpointer source, gpointer task_data,
                       GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  GroupMailData *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  GError *clash = check_address_clash (ld, sbv_connection_get_base_dn (conn), d);
  if (clash) {
    sbv_connection_release_ldap (conn);
    g_task_return_error (task, clash);
    return;
  }

  LDAPMod  m_mail, m_disp, m_proxy;
  char    *v_mail[2], *v_disp[2];
  replace_one (&m_mail, v_mail, "mail", d->mail);
  replace_one (&m_disp, v_disp, "displayName", d->display_name);
  m_proxy.mod_op     = LDAP_MOD_REPLACE;
  m_proxy.mod_type   = (char *) "proxyAddresses";
  m_proxy.mod_values = (d->proxies && d->proxies[0]) ? d->proxies : NULL;
  LDAPMod *mods[] = { &m_mail, &m_disp, &m_proxy, NULL };

  int   rc   = ldap_modify_ext_s (ld, d->dn, mods, NULL, NULL);
  char *diag = NULL;
  if (rc != LDAP_SUCCESS) ldap_get_option (ld, LDAP_OPT_DIAGNOSTIC_MESSAGE, &diag);
  sbv_connection_release_ldap (conn);

  if (rc == LDAP_SUCCESS) {
    g_task_return_boolean (task, TRUE);
  } else {
    const char *why = ldap_err2string (rc);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Couldn't save the mail settings: %s%s%s%s", why,
                             diag && *diag ? " (" : "", diag && *diag ? diag : "",
                             diag && *diag ? ")" : "");
  }
  if (diag) ldap_memfree (diag);
}

void
sbv_groups_set_mail_async (SbvConnection       *conn,
                           SbvGroup            *group,
                           const char          *mail,
                           const char          *display_name,
                           const char * const  *proxies,
                           GCancellable        *cancellable,
                           GAsyncReadyCallback  callback,
                           gpointer             user_data)
{
  GroupMailData *d = g_new0 (GroupMailData, 1);
  d->dn           = g_strdup (sbv_group_get_dn (group));
  d->mail         = g_strdup (mail);
  d->display_name = g_strdup (display_name);
  d->proxies      = g_strdupv ((char **) proxies);

  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) group_mail_data_free);
  g_task_run_in_thread (task, set_group_mail_thread);
  g_object_unref (task);
}

gboolean
sbv_groups_set_mail_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ── Create group ───────────────────────────────────────────────────────── */

typedef struct {
  char  *sam;
  char  *description;
  gint32 group_type;
  char  *container_dn;
} CreateGroupData;

/* Frees CreateGroupData previously passed via g_task_set_task_data. */
static void
create_group_data_free (CreateGroupData *d)
{
  g_free (d->sam);
  g_free (d->description);
  g_free (d->container_dn);
  g_free (d);
}

/* Worker thread: builds the LDAP entry and issues ldap_add_ext_s for a
 * new group. The CN is the sAMAccountName by convention (matches what AD's
 * own tooling does). */
static void
create_group_thread (GTask *task, gpointer source, gpointer task_data,
                     GCancellable *cancellable)
{
  SbvConnection   *conn = SBV_CONNECTION (source);
  CreateGroupData *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION,
                             "Not connected");
    return;
  }

  char *dn = sbv_dn_build ("CN", d->sam, d->container_dn);

  /* groupType is stored as a signed 32-bit; the security bit is the high
   * bit so we have to format with %d and let the natural signed wrap-around
   * produce the negative value AD expects. */
  char gt_buf[16];
  g_snprintf (gt_buf, sizeof gt_buf, "%d", (int) d->group_type);

  char *oc_vals[]   = { "top", "group", NULL };
  char *sam_vals[]  = { d->sam, NULL };
  char *gt_vals[]   = { gt_buf, NULL };
  char *desc_vals[] = { d->description, NULL };

  LDAPMod oc_mod   = { LDAP_MOD_ADD, "objectClass",    { .modv_strvals = oc_vals  } };
  LDAPMod sam_mod  = { LDAP_MOD_ADD, "sAMAccountName", { .modv_strvals = sam_vals } };
  LDAPMod gt_mod   = { LDAP_MOD_ADD, "groupType",      { .modv_strvals = gt_vals  } };
  LDAPMod desc_mod = { LDAP_MOD_ADD, "description",    { .modv_strvals = desc_vals } };

  LDAPMod *mods[5];
  int      n = 0;
  mods[n++] = &oc_mod;
  mods[n++] = &sam_mod;
  mods[n++] = &gt_mod;
  if (d->description && *d->description) mods[n++] = &desc_mod;
  mods[n] = NULL;

  int rc = ldap_add_ext_s (ld, dn, mods, NULL, NULL);
  sbv_connection_release_ldap (conn);

  if (rc != LDAP_SUCCESS) {
    g_free (dn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Create failed: %s", ldap_err2string (rc));
    return;
  }

  g_task_return_pointer (task, dn, g_free);
}

/* Public entry — see header. Validates required fields and dispatches to a
 * worker thread. */
void
sbv_groups_create_async (SbvConnection       *conn,
                          const char          *sam,
                          const char          *description,
                          gint32               group_type,
                          const char          *container_dn,
                          GCancellable        *cancellable,
                          GAsyncReadyCallback  callback,
                          gpointer             user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);

  if (!sam || !*sam || !container_dn || !*container_dn) {
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Group name and container are required");
    g_object_unref (task);
    return;
  }

  CreateGroupData *d = g_new0 (CreateGroupData, 1);
  d->sam          = g_strdup (sam);
  d->description  = g_strdup (description);
  d->group_type   = group_type;
  d->container_dn = g_strdup (container_dn);

  g_task_set_task_data (task, d, (GDestroyNotify) create_group_data_free);
  g_task_run_in_thread (task, create_group_thread);
  g_object_unref (task);
}

/* Returns the DN of the newly-created group (caller frees) or NULL on
 * error. */
char *
sbv_groups_create_finish (SbvConnection *conn,
                           GAsyncResult  *result,
                           GError       **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}

/* ── Delete group ───────────────────────────────────────────────────────── */

/* Worker thread: issues a single ldap_delete_ext_s call. */
static void
delete_group_thread (GTask *task, gpointer source, gpointer task_data,
                     GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  char          *dn   = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION,
                             "Not connected");
    return;
  }

  int rc = ldap_delete_ext_s (ld, dn, NULL, NULL);
  sbv_connection_release_ldap (conn);

  if (rc != LDAP_SUCCESS)
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Delete failed: %s", ldap_err2string (rc));
  else
    g_task_return_boolean (task, TRUE);
}

/* Public entry — schedules the delete on a worker thread. The group's DN
 * is captured at call time so the SbvGroup may be freed before completion. */
void
sbv_groups_delete_async (SbvConnection       *conn,
                          SbvGroup            *group,
                          GCancellable        *cancellable,
                          GAsyncReadyCallback  callback,
                          gpointer             user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, g_strdup (sbv_group_get_dn (group)), g_free);
  g_task_run_in_thread (task, delete_group_thread);
  g_object_unref (task);
}

/* Reports success/failure of a previously-scheduled delete. */
gboolean
sbv_groups_delete_finish (SbvConnection *conn,
                           GAsyncResult  *result,
                           GError       **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ── Primary group ──────────────────────────────────────────────────────── */

/* Reads the first value of the binary attribute `attr` on `dn`. Returns
 * NULL when it can't. Caller holds the LDAP lock and frees the result. */
static GBytes *
read_binary_attr (LDAP *ld, const char *dn, const char *attr)
{
  char          *attrs[] = { (char *) attr, NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *result  = NULL;
  GBytes        *out     = NULL;

  int rc = ldap_search_ext_s (ld, dn, LDAP_SCOPE_BASE, "(objectClass=*)",
                               attrs, 0, NULL, NULL, &tv, 1, &result);
  if (rc == LDAP_SUCCESS) {
    LDAPMessage    *entry = ldap_first_entry (ld, result);
    struct berval **bv    = entry ? ldap_get_values_len (ld, entry, attr) : NULL;
    if (bv && bv[0]) out = g_bytes_new (bv[0]->bv_val, bv[0]->bv_len);
    ldap_value_free_len (bv);
  }
  if (result) ldap_msgfree (result);
  return out;
}

/* Reads one string attribute from a search entry. Caller frees. */
static char *
entry_string (LDAP *ld, LDAPMessage *entry, const char *attr)
{
  struct berval **bv  = ldap_get_values_len (ld, entry, attr);
  char           *out = (bv && bv[0]) ? g_strndup (bv[0]->bv_val, bv[0]->bv_len) : NULL;
  ldap_value_free_len (bv);
  return out;
}

char *
sbv_groups_dn_for_rid_locked (LDAP *ld, const char *base, guint32 rid)
{
  GBytes *domain_sid = read_binary_attr (ld, base, "objectSid");
  if (!domain_sid) return NULL;

  gsize         len     = 0, sid_len = 0;
  const guint8 *d       = g_bytes_get_data (domain_sid, &len);
  guint8       *sid     = sbv_sid_append_rid (d, len, rid, &sid_len);
  g_bytes_unref (domain_sid);
  if (!sid) return NULL;

  char *escaped = sbv_ldap_filter_escape_binary (sid, sid_len);
  char *filter  = g_strdup_printf ("(&(objectClass=group)(objectSid=%s))", escaped);
  char *attrs[] = { (char *) "1.1", NULL };
  struct timeval tv = { 30, 0 };
  LDAPMessage *result = NULL;
  char        *dn     = NULL;

  int rc = ldap_search_ext_s (ld, base, LDAP_SCOPE_SUBTREE, filter, attrs, 0,
                               NULL, NULL, &tv, 1, &result);
  LDAPMessage *entry = (rc == LDAP_SUCCESS) ? ldap_first_entry (ld, result) : NULL;
  if (entry) {
    char *raw = ldap_get_dn (ld, entry);
    dn = g_strdup (raw);
    ldap_memfree (raw);
  }
  if (result) ldap_msgfree (result);
  g_free (filter);
  g_free (escaped);
  g_free (sid);
  return dn;
}

/* Runs on a GTask worker thread: finds the group by RID, then reads its
 * names. */
static void
lookup_rid_thread (GTask *task, gpointer source, gpointer task_data,
                   GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  guint32        rid  = GPOINTER_TO_UINT (task_data);
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  char     *dn    = sbv_groups_dn_for_rid_locked (ld, sbv_connection_get_base_dn (conn), rid);
  SbvGroup *group = NULL;
  if (dn) {
    char *attrs[] = { (char *) "cn", (char *) "sAMAccountName", NULL };
    struct timeval tv = { 30, 0 };
    LDAPMessage *result = NULL;
    int rc = ldap_search_ext_s (ld, dn, LDAP_SCOPE_BASE, "(objectClass=*)", attrs,
                                 0, NULL, NULL, &tv, 1, &result);
    LDAPMessage *entry = (rc == LDAP_SUCCESS) ? ldap_first_entry (ld, result) : NULL;
    if (entry) {
      char *cn  = entry_string (ld, entry, "cn");
      char *sam = entry_string (ld, entry, "sAMAccountName");
      group = sbv_group_new ();
      sbv_group_set_dn (group, dn);
      sbv_group_set_display_name (group, cn ? cn : sam);
      sbv_group_set_sam (group, sam);
      sbv_group_set_rid (group, rid);
      g_free (cn);
      g_free (sam);
    }
    if (result) ldap_msgfree (result);
  }
  sbv_connection_release_ldap (conn);
  g_free (dn);

  if (group)
    g_task_return_pointer (task, group, g_object_unref);
  else
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "No group has RID %u", rid);
}

void
sbv_groups_lookup_rid_async (SbvConnection       *conn,
                             gint64               rid,
                             GCancellable        *cancellable,
                             GAsyncReadyCallback  callback,
                             gpointer             user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, GUINT_TO_POINTER ((guint32) rid), NULL);
  g_task_run_in_thread (task, lookup_rid_thread);
  g_object_unref (task);
}

SbvGroup *
sbv_groups_lookup_rid_finish (SbvConnection *conn,
                              GAsyncResult  *result,
                              GError       **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}

/* Runs on a GTask worker thread: reads the group's RID from its objectSid
 * and writes it to the object's primaryGroupID. */
static void
set_primary_thread (GTask *task, gpointer source, gpointer task_data,
                    GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  MemberData    *d    = task_data;   /* group_dn and member_dn reused */
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  /* Samba accepts any group here, but Windows only allows global or
   * universal security groups. Check first so both behave the same. */
  GBytes *type_bytes = read_binary_attr (ld, d->group_dn, "groupType");
  gint64  type       = 0;
  if (type_bytes) {
    char *t = g_strndup (g_bytes_get_data (type_bytes, NULL), g_bytes_get_size (type_bytes));
    type = g_ascii_strtoll (t, NULL, 10);
    g_free (t);
    g_bytes_unref (type_bytes);
  }
  gboolean security = (type & 0x80000000) != 0;
  gboolean scope_ok = (type & 0x2) || (type & 0x8);   /* global or universal */
  if (!security || !scope_ok) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Only a global or universal security group can be "
                             "a primary group.");
    return;
  }

  GBytes *sid = read_binary_attr (ld, d->group_dn, "objectSid");
  gint64  rid = -1;
  if (sid) {
    gsize len = 0;
    const guint8 *p = g_bytes_get_data (sid, &len);
    rid = sbv_sid_rid (p, len);
    g_bytes_unref (sid);
  }
  if (rid < 0) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Couldn't read the group's SID");
    return;
  }

  char    *rid_text = g_strdup_printf ("%" G_GINT64_FORMAT, rid);
  char    *vals[]   = { rid_text, NULL };
  LDAPMod  mod      = { LDAP_MOD_REPLACE, (char *) "primaryGroupID",
                        { .modv_strvals = vals } };
  LDAPMod *mods[]   = { &mod, NULL };
  int rc = ldap_modify_ext_s (ld, d->member_dn, mods, NULL, NULL);
  sbv_connection_release_ldap (conn);
  g_free (rid_text);

  if (rc == LDAP_UNWILLING_TO_PERFORM || rc == LDAP_CONSTRAINT_VIOLATION)
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "The DC refused. The account must already be a "
                             "member of the group.");
  else if (rc != LDAP_SUCCESS)
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Modify failed: %s", ldap_err2string (rc));
  else
    g_task_return_boolean (task, TRUE);
}

void
sbv_groups_set_primary_async (SbvConnection       *conn,
                              const char          *object_dn,
                              const char          *group_dn,
                              GCancellable        *cancellable,
                              GAsyncReadyCallback  callback,
                              gpointer             user_data)
{
  MemberData *d = g_new0 (MemberData, 1);
  d->group_dn   = g_strdup (group_dn);
  d->member_dn  = g_strdup (object_dn);

  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) member_data_free);
  g_task_run_in_thread (task, set_primary_thread);
  g_object_unref (task);
}

gboolean
sbv_groups_set_primary_finish (SbvConnection *conn,
                               GAsyncResult  *result,
                               GError       **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}
