#pragma once

#include <glib-object.h>

G_BEGIN_DECLS

#define SBV_TYPE_GROUP (sbv_group_get_type ())
G_DECLARE_FINAL_TYPE (SbvGroup, sbv_group, SBV, GROUP, GObject)

SbvGroup   *sbv_group_new              (void);

const char *sbv_group_get_dn           (SbvGroup *self);
const char *sbv_group_get_sam          (SbvGroup *self);
const char *sbv_group_get_display_name (SbvGroup *self);
const char *sbv_group_get_description  (SbvGroup *self);
gint32      sbv_group_get_group_type   (SbvGroup *self); /* raw groupType attribute */
/* Mail attributes: mail, displayName and the multi-valued proxyAddresses
 * (a GStrv the caller does not own). Each is NULL when absent. */
const char *sbv_group_get_mail              (SbvGroup *self);
const char *sbv_group_get_mail_display_name (SbvGroup *self);
const char * const *sbv_group_get_proxy_addresses (SbvGroup *self);
/* Returns a GStrv (NULL-terminated array) of member DNs; caller does not own */
const char * const *sbv_group_get_members (SbvGroup *self);
guint        sbv_group_get_member_count   (SbvGroup *self);
/* RFC2307 / POSIX attributes; -1 means attribute not present */
gint         sbv_group_get_gid_number     (SbvGroup *self);
/* Last subauthority of objectSid (the RID); -1 if SID was missing or
 * malformed. Used to recognise well-known built-in groups (Domain
 * Admins = 512, Schema Admins = 518, etc.) so we can warn before
 * actions that would break their ID_TYPE_BOTH mapping. */
gint64       sbv_group_get_rid            (SbvGroup *self);
/* Returns a GStrv of Unix usernames (memberUid); caller does not own */
const char * const *sbv_group_get_member_uid       (SbvGroup *self);
guint               sbv_group_get_member_uid_count  (SbvGroup *self);

void        sbv_group_set_dn           (SbvGroup *self, const char *dn);
void        sbv_group_set_sam          (SbvGroup *self, const char *sam);
void        sbv_group_set_display_name (SbvGroup *self, const char *name);
void        sbv_group_set_description  (SbvGroup *self, const char *desc);
void        sbv_group_set_group_type   (SbvGroup *self, gint32 type);
void        sbv_group_set_mail         (SbvGroup *self, const char *mail);
void        sbv_group_set_mail_display_name (SbvGroup *self, const char *name);
/* Takes ownership of a NULL-terminated array of strings */
void        sbv_group_set_proxy_addresses   (SbvGroup *self, char **proxies);
/* Takes ownership of a NULL-terminated array of strings */
void        sbv_group_set_members      (SbvGroup *self, char **members);
void        sbv_group_set_gid_number   (SbvGroup *self, gint gid);
void        sbv_group_set_rid           (SbvGroup *self, gint64 rid);
/* Takes ownership of a NULL-terminated array of Unix usernames */
void        sbv_group_set_member_uid   (SbvGroup *self, char **uids);
/* Raw LDAP attributes — GHashTable<char*,GStrv>; takes/returns ownership */
GHashTable *sbv_group_get_ldap_attrs   (SbvGroup *self);
void        sbv_group_set_ldap_attrs   (SbvGroup *self, GHashTable *attrs);

/* Returns the name of a well-known domain group from its RID, such as
 * "Domain Users" for 513. Returns NULL for other RIDs. Used to label a
 * primary group without a directory lookup. */
const char *sbv_group_well_known_name (gint64 rid);

/* Orders groups for the list the way they are shown: by its display name, or sAMAccountName when that is missing. A
 * GCompareDataFunc for g_list_store_sort. */
gint sbv_group_compare_by_name (gconstpointer a, gconstpointer b, gpointer user_data);

G_END_DECLS
