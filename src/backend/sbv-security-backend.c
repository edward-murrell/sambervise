#include "sbv-security-backend.h"
#include "../model/sbv-repl.h"
#include "../sbv-error.h"

#include <ldap.h>
#include <lber.h>
#include <string.h>

#define SD_FLAGS_OID   "1.2.840.113556.1.4.801"
#define SD_FLAGS_READ  0x7   /* owner, group and DACL */
#define GUID_CACHE_KEY "sbv-security-guid-names"

/* Guards the per-connection GUID cache. */
static GMutex guid_cache_lock;

/* Frees an SbvGuidName. */
static void
guid_name_free (SbvGuidName *g)
{
  if (!g) return;
  g_free (g->name);
  g_free (g);
}

void
sbv_security_info_free (SbvSecurityInfo *info)
{
  if (!info) return;
  g_free (info->dn);
  sbv_sd_free (info->sd);
  g_clear_pointer (&info->sid_names, g_hash_table_unref);
  g_clear_pointer (&info->guid_names, g_hash_table_unref);
  g_free (info);
}

const char *
sbv_security_info_sid_name (const SbvSecurityInfo *info, const char *sid)
{
  const char *name = sid ? g_hash_table_lookup (info->sid_names, sid) : NULL;
  return name ? name : sid;
}

const SbvGuidName *
sbv_security_info_guid (const SbvSecurityInfo *info, const char *guid)
{
  return guid ? g_hash_table_lookup (info->guid_names, guid) : NULL;
}

/* Returns the first value of `attr` as a string. Caller frees. */
static char *
first_value (LDAP *ld, LDAPMessage *e, const char *attr)
{
  struct berval **bv = ldap_get_values_len (ld, e, attr);
  char *v = bv && bv[0] ? g_strndup (bv[0]->bv_val, bv[0]->bv_len) : NULL;
  ldap_value_free_len (bv);
  return v;
}

/* Reads one rootDSE attribute. Caller frees. */
static char *
root_dse_value (LDAP *ld, const char *attr)
{
  char          *attrs[] = { (char *) attr, NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;
  char          *v       = NULL;
  if (ldap_search_ext_s (ld, "", LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                         NULL, NULL, &tv, 1, &res) == LDAP_SUCCESS) {
    LDAPMessage *e = ldap_first_entry (ld, res);
    if (e) v = first_value (ld, e, attr);
  }
  if (res) ldap_msgfree (res);
  return v;
}

/* Adds every schema attribute and class to `names`, keyed by
 * schemaIDGUID. */
static void
load_schema_names (LDAP *ld, GHashTable *names)
{
  char *schema = root_dse_value (ld, "schemaNamingContext");
  if (!schema) return;

  char *attrs[] = { (char *) "lDAPDisplayName", (char *) "schemaIDGUID",
                    (char *) "objectClass", NULL };
  struct timeval tv  = { 60, 0 };
  LDAPMessage   *res = NULL;
  int rc = ldap_search_ext_s (ld, schema, LDAP_SCOPE_ONELEVEL, "(schemaIDGUID=*)", attrs, 0,
                              NULL, NULL, &tv, 0, &res);
  if (rc == LDAP_SUCCESS || rc == LDAP_SIZELIMIT_EXCEEDED) {
    for (LDAPMessage *e = ldap_first_entry (ld, res); e; e = ldap_next_entry (ld, e)) {
      struct berval **guid = ldap_get_values_len (ld, e, "schemaIDGUID");
      char *name = first_value (ld, e, "lDAPDisplayName");
      if (guid && guid[0] && guid[0]->bv_len == 16 && name) {
        SbvGuidName *g = g_new0 (SbvGuidName, 1);
        g->name = g_steal_pointer (&name);
        g->kind = SBV_GUID_ATTRIBUTE;
        struct berval **cls = ldap_get_values_len (ld, e, "objectClass");
        for (int i = 0; cls && cls[i]; i++)
          if (cls[i]->bv_len == 11 && g_ascii_strncasecmp (cls[i]->bv_val, "classSchema", 11) == 0)
            g->kind = SBV_GUID_CLASS;
        ldap_value_free_len (cls);
        g_hash_table_replace (names, sbv_guid_to_string ((const guint8 *) guid[0]->bv_val), g);
      }
      g_free (name);
      ldap_value_free_len (guid);
    }
  }
  if (res) ldap_msgfree (res);
  g_free (schema);
}

/* Adds the extended rights, property sets and validated writes from
 * CN=Extended-Rights to `names`, keyed by rightsGuid. */
static void
load_extended_rights (LDAP *ld, GHashTable *names)
{
  char *config = root_dse_value (ld, "configurationNamingContext");
  if (!config) return;

  char *base    = g_strdup_printf ("CN=Extended-Rights,%s", config);
  char *attrs[] = { (char *) "displayName", (char *) "rightsGuid",
                    (char *) "validAccesses", NULL };
  struct timeval tv  = { 60, 0 };
  LDAPMessage   *res = NULL;
  int rc = ldap_search_ext_s (ld, base, LDAP_SCOPE_ONELEVEL, "(objectClass=controlAccessRight)",
                              attrs, 0, NULL, NULL, &tv, 0, &res);
  if (rc == LDAP_SUCCESS || rc == LDAP_SIZELIMIT_EXCEEDED) {
    for (LDAPMessage *e = ldap_first_entry (ld, res); e; e = ldap_next_entry (ld, e)) {
      char *guid   = first_value (ld, e, "rightsGuid");
      char *name   = first_value (ld, e, "displayName");
      char *access = first_value (ld, e, "validAccesses");
      if (guid && name) {
        guint64 va = access ? g_ascii_strtoull (access, NULL, 10) : 0;
        SbvGuidName *g = g_new0 (SbvGuidName, 1);
        g->name = g_steal_pointer (&name);
        g->kind = (va & 0x100) ? SBV_GUID_EXTENDED_RIGHT
                : (va & 0x8)   ? SBV_GUID_VALIDATED_WRITE
                : (va & 0x30)  ? SBV_GUID_PROPERTY_SET
                               : SBV_GUID_EXTENDED_RIGHT;
        g_hash_table_replace (names, g_ascii_strdown (guid, -1), g);
      }
      g_free (guid);
      g_free (name);
      g_free (access);
    }
  }
  if (res) ldap_msgfree (res);
  g_free (base);
  g_free (config);
}

/* Returns the connection's GUID names, reading them on first use. Runs
 * on a worker thread with the LDAP handle held. Caller unrefs. */
static GHashTable *
guid_names_for (SbvConnection *conn, LDAP *ld)
{
  g_mutex_lock (&guid_cache_lock);
  GHashTable *names = g_object_get_data (G_OBJECT (conn), GUID_CACHE_KEY);
  if (!names) {
    names = g_hash_table_new_full (g_str_hash, g_str_equal, g_free,
                                   (GDestroyNotify) guid_name_free);
    load_schema_names (ld, names);
    load_extended_rights (ld, names);
    /* Don't keep an empty table, so a later read can try again. */
    if (g_hash_table_size (names) > 0)
      g_object_set_data_full (G_OBJECT (conn), GUID_CACHE_KEY,
                              g_hash_table_ref (names),
                              (GDestroyNotify) g_hash_table_unref);
  } else {
    g_hash_table_ref (names);
  }
  g_mutex_unlock (&guid_cache_lock);
  return names;
}

/* Looks up the account for `sid` with a <SID=…> base search. Returns
 * "Name (sAMAccountName)", or the name alone when they match, or NULL.
 * Caller frees. */
static char *
lookup_sid (LDAP *ld, const char *sid)
{
  char          *base    = g_strdup_printf ("<SID=%s>", sid);
  char          *attrs[] = { (char *) "name", (char *) "sAMAccountName", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;
  char          *out     = NULL;
  if (ldap_search_ext_s (ld, base, LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                         NULL, NULL, &tv, 1, &res) == LDAP_SUCCESS) {
    LDAPMessage *e = ldap_first_entry (ld, res);
    if (e) {
      char *name = first_value (ld, e, "name");
      char *sam  = first_value (ld, e, "sAMAccountName");
      if (name && sam && g_ascii_strcasecmp (name, sam) != 0)
        out = g_strdup_printf ("%s (%s)", name, sam);
      else
        out = g_strdup (name ? name : sam);
      g_free (name);
      g_free (sam);
    }
  }
  if (res) ldap_msgfree (res);
  g_free (base);
  if (out && g_str_has_prefix (sid, "S-1-5-32-")) {
    char *b = g_strdup_printf ("BUILTIN\\%s", out);
    g_free (out);
    out = b;
  }
  return out;
}

/* Adds a name for `sid` to `names` unless it already has one. */
static void
resolve_sid (LDAP *ld, GHashTable *names, const char *sid)
{
  if (!sid || g_hash_table_contains (names, sid)) return;
  const char *known = sbv_sid_wellknown_name (sid);
  char       *name  = known ? g_strdup (known) : lookup_sid (ld, sid);
  g_hash_table_insert (names, g_strdup (sid), name ? name : g_strdup (sid));
}

/* Reads nTSecurityDescriptor of `dn` with the SD_FLAGS control. Returns
 * the LDAP result code. Sets `out` to the raw value, which the caller
 * frees with ber_bvfree. */
static int
read_descriptor (LDAP *ld, const char *dn, struct berval **out)
{
  BerElement    *ber = ber_alloc_t (LBER_USE_DER);
  struct berval *val = NULL;
  ber_printf (ber, "{i}", SD_FLAGS_READ);
  ber_flatten (ber, &val);
  ber_free (ber, 1);

  LDAPControl    ctrl    = { (char *) SD_FLAGS_OID, *val, 1 };
  LDAPControl   *ctrls[] = { &ctrl, NULL };
  char          *attrs[] = { (char *) "nTSecurityDescriptor", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;

  *out = NULL;
  int rc = ldap_search_ext_s (ld, dn, LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                              ctrls, NULL, &tv, 1, &res);
  if (rc == LDAP_SUCCESS) {
    LDAPMessage *e = ldap_first_entry (ld, res);
    struct berval **bv = e ? ldap_get_values_len (ld, e, "nTSecurityDescriptor") : NULL;
    if (bv && bv[0]) *out = ber_dupbv (NULL, bv[0]);
    ldap_value_free_len (bv);
    if (!*out) rc = LDAP_INSUFFICIENT_ACCESS;
  }
  if (res) ldap_msgfree (res);
  ber_bvfree (val);
  return rc;
}

/* Worker: reads the descriptor and resolves its names. Runs on a GTask
 * thread. */
static void
read_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  const char    *dn   = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  struct berval *raw = NULL;
  int rc = read_descriptor (ld, dn, &raw);
  if (rc != LDAP_SUCCESS) {
    sbv_connection_release_ldap (conn);
    if (rc == LDAP_INSUFFICIENT_ACCESS)
      g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                               "You don't have permission to read this object's permissions.");
    else if (rc == LDAP_NO_SUCH_OBJECT)
      g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                               "The object no longer exists.");
    else
      g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                               "Couldn't read the permissions: %s", ldap_err2string (rc));
    return;
  }

  GError     *error = NULL;
  SbvSecDesc *sd    = sbv_sd_parse ((const guint8 *) raw->bv_val, raw->bv_len, &error);
  ber_bvfree (raw);
  if (!sd) {
    sbv_connection_release_ldap (conn);
    g_task_return_error (task, error);
    return;
  }

  SbvSecurityInfo *info = g_new0 (SbvSecurityInfo, 1);
  info->dn         = g_strdup (dn);
  info->sd         = sd;
  info->sid_names  = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  info->guid_names = guid_names_for (conn, ld);

  resolve_sid (ld, info->sid_names, sd->owner);
  resolve_sid (ld, info->sid_names, sd->group);
  for (guint i = 0; sd->dacl && i < sd->dacl->len; i++)
    resolve_sid (ld, info->sid_names, ((SbvAce *) g_ptr_array_index (sd->dacl, i))->sid);

  sbv_connection_release_ldap (conn);
  g_task_return_pointer (task, info, (GDestroyNotify) sbv_security_info_free);
}

void
sbv_security_read_async (SbvConnection *conn, const char *dn, GCancellable *cancellable,
                         GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, g_strdup (dn), g_free);
  g_task_run_in_thread (task, read_thread);
  g_object_unref (task);
}

SbvSecurityInfo *
sbv_security_read_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}
