#include "sbv-deleted-backend.h"
#include "sbv-dn.h"
#include "../model/sbv-search.h"
#include "../sbv-error.h"

#include <ldap.h>
#include <lber.h>
#include <string.h>

#define SHOW_DELETED_OID  "1.2.840.113556.1.4.417"
#define SHOW_RECYCLED_OID "1.2.840.113556.1.4.2064"

void
sbv_deleted_list_free (SbvDeletedList *list)
{
  if (!list) return;
  g_clear_pointer (&list->objects, g_ptr_array_unref);
  g_free (list);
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

/* Returns TRUE when the forest's Partitions object lists the Recycle Bin
 * in msDS-EnabledFeature. The value is the feature's DN, so match on its
 * name. */
static gboolean
recycle_bin_enabled (LDAP *ld)
{
  char          *dse_attrs[] = { (char *) "configurationNamingContext", NULL };
  struct timeval tv          = { 30, 0 };
  LDAPMessage   *res         = NULL;
  gboolean       on          = FALSE;

  if (ldap_search_ext_s (ld, "", LDAP_SCOPE_BASE, "(objectClass=*)", dse_attrs, 0,
                         NULL, NULL, &tv, 1, &res) != LDAP_SUCCESS) {
    if (res) ldap_msgfree (res);
    return FALSE;
  }
  LDAPMessage *e      = ldap_first_entry (ld, res);
  char        *config = e ? first_value (ld, e, "configurationNamingContext") : NULL;
  ldap_msgfree (res);
  res = NULL;
  if (!config) return FALSE;

  char *parts   = g_strdup_printf ("CN=Partitions,%s", config);
  char *attrs[] = { (char *) "msDS-EnabledFeature", NULL };
  if (ldap_search_ext_s (ld, parts, LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                         NULL, NULL, &tv, 1, &res) == LDAP_SUCCESS) {
    e = ldap_first_entry (ld, res);
    struct berval **bv = e ? ldap_get_values_len (ld, e, "msDS-EnabledFeature") : NULL;
    for (int i = 0; bv && bv[i]; i++) {
      char *v = g_ascii_strdown (bv[i]->bv_val, bv[i]->bv_len);
      if (strstr (v, "cn=recycle bin feature,")) on = TRUE;
      g_free (v);
    }
    ldap_value_free_len (bv);
  }
  if (res) ldap_msgfree (res);
  g_free (parts);
  g_free (config);
  return on;
}

/* Builds one object from a search entry. */
static SbvDeletedObject *
object_from_entry (LDAP *ld, LDAPMessage *e)
{
  SbvDeletedObject *o = g_new0 (SbvDeletedObject, 1);
  char *dn = ldap_get_dn (ld, e);
  o->dn = g_strdup (dn);
  ldap_memfree (dn);

  struct berval **cls = ldap_get_values_len (ld, e, "objectClass");
  GPtrArray *classes = g_ptr_array_new_with_free_func (g_free);
  for (int i = 0; cls && cls[i]; i++)
    g_ptr_array_add (classes, g_strndup (cls[i]->bv_val, cls[i]->bv_len));
  g_ptr_array_add (classes, NULL);
  ldap_value_free_len (cls);
  o->kind = sbv_deleted_kind_from_classes ((const char * const *) classes->pdata);
  g_ptr_array_unref (classes);

  char *raw = first_value (ld, e, o->kind == SBV_DELETED_OU ? "ou" : "cn");
  if (!raw) raw = first_value (ld, e, "name");
  o->name = sbv_deleted_clean_name (raw);
  g_free (raw);

  o->sam         = first_value (ld, e, "sAMAccountName");
  o->last_parent = first_value (ld, e, "lastKnownParent");

  char *changed = first_value (ld, e, "whenChanged");
  gint64 ft = sbv_gentime_to_filetime (changed);
  o->deleted = ft > 0 ? ft / 10000000LL - 11644473600LL : 0;
  g_free (changed);

  char *rec = first_value (ld, e, "isRecycled");
  o->recycled = rec && g_ascii_strcasecmp (rec, "TRUE") == 0;
  g_free (rec);

  char *uac = first_value (ld, e, "userAccountControl");
  o->uac = uac ? g_ascii_strtoll (uac, NULL, 10) : -1;
  g_free (uac);
  return o;
}

/* Worker: reads the Recycle Bin state and the deleted objects. Runs on a
 * GTask thread. */
static void
list_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *cancellable)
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

  SbvDeletedList *list = g_new0 (SbvDeletedList, 1);
  list->objects     = g_ptr_array_new_with_free_func ((GDestroyNotify) sbv_deleted_object_free);
  list->recycle_bin = recycle_bin_enabled (ld);

  /* Show-recycled is for Windows DCs. Samba shows recycled objects with
   * show-deleted alone and ignores it. */
  LDAPControl  del  = { (char *) SHOW_DELETED_OID,  { 0, NULL }, 1 };
  LDAPControl  rec  = { (char *) SHOW_RECYCLED_OID, { 0, NULL }, 0 };
  LDAPControl *ctrls[] = { &del, &rec, NULL };
  char *attrs[] = { (char *) "cn", (char *) "ou", (char *) "name", (char *) "objectClass",
                    (char *) "sAMAccountName", (char *) "lastKnownParent",
                    (char *) "whenChanged", (char *) "isRecycled",
                    (char *) "userAccountControl", NULL };
  char          *base = g_strdup_printf ("CN=Deleted Objects,%s",
                                         sbv_connection_get_base_dn (conn));
  struct timeval tv   = { 60, 0 };
  LDAPMessage   *res  = NULL;
  int rc = ldap_search_ext_s (ld, base, LDAP_SCOPE_ONELEVEL, "(isDeleted=TRUE)", attrs, 0,
                              ctrls, NULL, &tv, 0, &res);
  if (rc == LDAP_SUCCESS || rc == LDAP_SIZELIMIT_EXCEEDED) {
    for (LDAPMessage *e = ldap_first_entry (ld, res); e; e = ldap_next_entry (ld, e))
      g_ptr_array_add (list->objects, object_from_entry (ld, e));
  }
  if (res) ldap_msgfree (res);
  sbv_connection_release_ldap (conn);
  g_free (base);

  if (rc != LDAP_SUCCESS && rc != LDAP_SIZELIMIT_EXCEEDED && rc != LDAP_NO_SUCH_OBJECT) {
    sbv_deleted_list_free (list);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_LDAP,
                             "Couldn't read Deleted Objects: %s", ldap_err2string (rc));
    return;
  }
  g_ptr_array_sort (list->objects, sbv_deleted_compare);
  g_task_return_pointer (task, list, (GDestroyNotify) sbv_deleted_list_free);
}

void
sbv_deleted_list_async (SbvConnection *conn, GCancellable *cancellable,
                        GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_run_in_thread (task, list_thread);
  g_object_unref (task);
}

SbvDeletedList *
sbv_deleted_list_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}

/* What a restore needs, copied for the worker. */
typedef struct {
  char          *dn;
  char          *new_dn;
  gint64         uac;
  gboolean       disable;
} RestoreData;

/* Frees a RestoreData. */
static void
restore_data_free (RestoreData *d)
{
  g_free (d->dn);
  g_free (d->new_dn);
  g_free (d);
}

/* Turns a failed restore into a message for the user. */
static GError *
restore_error (LDAP *ld, int rc, const char *new_dn)
{
  char *parent_dn = NULL;
  sbv_dn_split (new_dn, NULL, &parent_dn);
  char *parent = parent_dn ? sbv_dn_rdn_value (parent_dn) : NULL;
  if (!parent) parent = g_strdup (parent_dn ? parent_dn : "?");
  g_free (parent_dn);
  char *msg = NULL;
  switch (rc) {
    case LDAP_ALREADY_EXISTS:
      msg = g_strdup_printf ("Something called that is already in %s. "
                             "Rename or move it, or restore elsewhere.", parent);
      break;
    case LDAP_NO_SUCH_OBJECT:
      msg = g_strdup_printf ("The container %s no longer exists. Restore elsewhere, "
                             "or restore the container first.", parent);
      break;
    case LDAP_INSUFFICIENT_ACCESS:
      msg = g_strdup ("Access denied. Restoring needs the right to reanimate "
                      "tombstones, which Domain Admins have.");
      break;
    default: {
      char *diag = NULL;
      ldap_get_option (ld, LDAP_OPT_DIAGNOSTIC_MESSAGE, &diag);
      msg = g_strdup_printf ("Couldn't restore: %s%s%s", ldap_err2string (rc),
                             diag && *diag ? ". " : "", diag && *diag ? diag : "");
      ldap_memfree (diag);
      break;
    }
  }
  GError *err = g_error_new_literal (SBV_ERROR, SBV_ERROR_LDAP, msg);
  g_free (msg);
  g_free (parent);
  return err;
}

/* Worker: removes isDeleted and sets the new DN in one modify, then
 * disables the account if asked. Runs on a GTask thread. */
static void
restore_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  RestoreData   *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  LDAPControl  del     = { (char *) SHOW_DELETED_OID, { 0, NULL }, 1 };
  LDAPControl *ctrls[] = { &del, NULL };
  char        *dn_vals[] = { d->new_dn, NULL };
  LDAPMod undel = { LDAP_MOD_DELETE,  (char *) "isDeleted",         { .modv_strvals = NULL } };
  LDAPMod newdn = { LDAP_MOD_REPLACE, (char *) "distinguishedName", { .modv_strvals = dn_vals } };
  LDAPMod *mods[] = { &undel, &newdn, NULL };

  int     rc  = ldap_modify_ext_s (ld, d->dn, mods, ctrls, NULL);
  GError *err = rc == LDAP_SUCCESS ? NULL : restore_error (ld, rc, d->new_dn);

  if (!err && d->disable && d->uac >= 0 && !(d->uac & 0x2)) {
    char  uac[32];
    char *uac_vals[] = { uac, NULL };
    g_snprintf (uac, sizeof uac, "%" G_GINT64_FORMAT, d->uac | 0x2);
    LDAPMod  m      = { LDAP_MOD_REPLACE, (char *) "userAccountControl", { .modv_strvals = uac_vals } };
    LDAPMod *mods2[] = { &m, NULL };
    int mrc = ldap_modify_ext_s (ld, d->new_dn, mods2, NULL, NULL);
    if (mrc != LDAP_SUCCESS)
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                         "Restored, but couldn't disable the account: %s. "
                         "Disable it or set a password now.", ldap_err2string (mrc));
  }
  sbv_connection_release_ldap (conn);

  if (err) g_task_return_error (task, err);
  else     g_task_return_pointer (task, g_strdup (d->new_dn), g_free);
}

void
sbv_deleted_restore_async (SbvConnection *conn, const SbvDeletedObject *obj,
                           const char *parent_dn, gboolean disable,
                           GCancellable *cancellable,
                           GAsyncReadyCallback callback, gpointer user_data)
{
  RestoreData *d = g_new0 (RestoreData, 1);
  d->dn      = g_strdup (obj->dn);
  d->new_dn  = sbv_dn_build (sbv_deleted_rdn_type (obj->kind), obj->name, parent_dn);
  d->uac     = obj->uac;
  d->disable = disable;
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) restore_data_free);
  g_task_run_in_thread (task, restore_thread);
  g_object_unref (task);
}

char *
sbv_deleted_restore_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}
