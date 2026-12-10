#pragma once

#include <glib-object.h>

G_BEGIN_DECLS

#define SBV_TYPE_USER (sbv_user_get_type ())
G_DECLARE_FINAL_TYPE (SbvUser, sbv_user, SBV, USER, GObject)

SbvUser    *sbv_user_new                 (void);

const char *sbv_user_get_dn              (SbvUser *self);
const char *sbv_user_get_sam             (SbvUser *self);
const char *sbv_user_get_cn              (SbvUser *self); /* cn = full name */
const char *sbv_user_get_display_name    (SbvUser *self); /* displayName */
const char *sbv_user_get_given_name      (SbvUser *self); /* givenName */
const char *sbv_user_get_sn              (SbvUser *self); /* sn = surname */
const char *sbv_user_get_email           (SbvUser *self);
const char *sbv_user_get_description     (SbvUser *self);
gboolean    sbv_user_get_enabled         (SbvUser *self);
gint64      sbv_user_get_uac             (SbvUser *self); /* raw userAccountControl */
gint64      sbv_user_get_pwd_last_set    (SbvUser *self); /* 0 = must change at next logon */
gint64      sbv_user_get_account_expires (SbvUser *self); /* Windows FILETIME; G_MAXINT64 = never */
/* RFC2307 / POSIX attributes; -1 means attribute not present */
gint        sbv_user_get_uid_number      (SbvUser *self);
gint        sbv_user_get_gid_number      (SbvUser *self);
const char *sbv_user_get_login_shell     (SbvUser *self);
const char *sbv_user_get_unix_home_dir   (SbvUser *self);
const char *sbv_user_get_gecos           (SbvUser *self);

void        sbv_user_set_dn              (SbvUser *self, const char *dn);
void        sbv_user_set_sam             (SbvUser *self, const char *sam);
void        sbv_user_set_cn              (SbvUser *self, const char *cn);
void        sbv_user_set_display_name    (SbvUser *self, const char *name);
void        sbv_user_set_given_name      (SbvUser *self, const char *given);
void        sbv_user_set_sn              (SbvUser *self, const char *sn);
void        sbv_user_set_email           (SbvUser *self, const char *email);
void        sbv_user_set_description     (SbvUser *self, const char *desc);
void        sbv_user_set_enabled         (SbvUser *self, gboolean enabled);
void        sbv_user_set_uac             (SbvUser *self, gint64 uac);
void        sbv_user_set_pwd_last_set    (SbvUser *self, gint64 val);

/* lastLogonTimestamp and whenCreated as FILETIMEs; 0 when unknown. The
 * timestamp replicates, so it can lag the real last logon by up to two
 * weeks. */
gint64      sbv_user_get_last_logon      (SbvUser *self);
void        sbv_user_set_last_logon      (SbvUser *self, gint64 ft);
gint64      sbv_user_get_created         (SbvUser *self);
void        sbv_user_set_created         (SbvUser *self, gint64 ft);
void        sbv_user_set_account_expires (SbvUser *self, gint64 val);
void        sbv_user_set_uid_number      (SbvUser *self, gint uid);
void        sbv_user_set_gid_number      (SbvUser *self, gint gid);
void        sbv_user_set_login_shell     (SbvUser *self, const char *shell);
void        sbv_user_set_unix_home_dir   (SbvUser *self, const char *home);
void        sbv_user_set_gecos           (SbvUser *self, const char *gecos);
/* Lockout. lockout_time is the raw lockoutTime FILETIME (0 = not set).
 * lockout_end is when it ends: 0 = unknown, G_MAXINT64 = until an admin
 * unlocks it. */
gint64      sbv_user_get_lockout_time    (SbvUser *self);
gboolean    sbv_user_get_locked_out      (SbvUser *self);
gint64      sbv_user_get_lockout_end     (SbvUser *self);
void        sbv_user_set_lockout_time    (SbvUser *self, gint64 filetime);
void        sbv_user_set_locked_out      (SbvUser *self, gboolean locked);
void        sbv_user_set_lockout_end     (SbvUser *self, gint64 filetime);
/* Works out when a lockout ends, from lockoutTime, the domain's
 * lockoutDuration (a negative interval) and the current FILETIME.
 * Returns 0 when the account isn't locked, G_MAXINT64 when it stays
 * locked until an admin unlocks it, or the FILETIME it ends. */
gint64      sbv_user_lockout_end         (gint64 lockout_time,
                                          gint64 lockout_duration,
                                          gint64 now);
/* Password expiry. TRUE when the password has expired and must be
 * changed before the account can log on. */
gboolean    sbv_user_get_password_expired (SbvUser *self);
void        sbv_user_set_password_expired (SbvUser *self, gboolean expired);
/* Works out whether a password has expired from userAccountControl,
 * pwdLastSet, the domain's maxPwdAge (a negative interval) and the
 * current FILETIME. Used when the DC doesn't return the computed flag. */
gboolean    sbv_user_password_expired    (gint64 uac,
                                          gint64 pwd_last_set,
                                          gint64 max_pwd_age,
                                          gint64 now);
/* Windows profile: homeDirectory, homeDrive, scriptPath, profilePath.
 * NULL means the attribute is not present. */
const char *sbv_user_get_home_directory  (SbvUser *self);
const char *sbv_user_get_home_drive      (SbvUser *self);
const char *sbv_user_get_script_path     (SbvUser *self);
const char *sbv_user_get_profile_path    (SbvUser *self);
void        sbv_user_set_home_directory  (SbvUser *self, const char *path);
void        sbv_user_set_home_drive      (SbvUser *self, const char *drive);
void        sbv_user_set_script_path     (SbvUser *self, const char *path);
void        sbv_user_set_profile_path    (SbvUser *self, const char *path);
/* Turns a drive letter such as "h" or "H:" into "H:". Returns NULL when
 * the text isn't a single letter with an optional colon. Caller frees. */
char       *sbv_user_normalise_home_drive (const char *drive);
/* Group membership. member_of holds the memberOf DNs, which leave out
 * the primary group. primary_group_id is the primary group's RID, or -1
 * when it isn't set. set_member_of takes ownership of the vector. */
const char * const *sbv_user_get_member_of        (SbvUser *self);
gint                sbv_user_get_primary_group_id (SbvUser *self);
void                sbv_user_set_member_of        (SbvUser *self, char **dns);
void                sbv_user_set_primary_group_id (SbvUser *self, gint rid);
/* The user's own RID, the last part of its objectSid, or -1. */
gint64              sbv_user_get_rid              (SbvUser *self);
void                sbv_user_set_rid              (SbvUser *self, gint64 rid);
/* The DN of the fine-grained password policy that covers the user
 * (msDS-ResultantPSO), or NULL when the domain policy applies. */
const char *sbv_user_get_resultant_pso    (SbvUser *self);
void        sbv_user_set_resultant_pso    (SbvUser *self, const char *dn);
/* Turns a DC's diagnostic text into a line for the user. It drops the
 * leading error code and Samba's internal function name, so
 * "0000052D: Constraint violation - check_password_restrictions: the
 * password is too short." becomes "The password is too short.".
 * Returns NULL for NULL or empty text. Caller frees. */
char       *sbv_user_clean_diagnostic     (const char *diag);
/* Copy-from-template helpers (R9). */
/* userAccountControl option bits a copied user takes from its template:
 * ENCRYPTED_TEXT_PWD_ALLOWED, DONT_EXPIRE_PASSWD, SMARTCARD_REQUIRED,
 * NOT_DELEGATED, USE_DES_KEY_ONLY and DONT_REQ_PREAUTH. */
#define SBV_USER_TEMPLATE_UAC_MASK \
  (0x0080 | 0x10000 | 0x40000 | 0x100000 | 0x200000 | 0x400000)
/* Returns new_uac with the template's option bits copied in. Every other
 * bit, including ACCOUNTDISABLE, keeps its value from new_uac. */
gint64      sbv_user_template_uac        (gint64 new_uac, gint64 template_uac);
/* Rewrites a template's path for a new user. "%username%" (any case)
 * becomes new_sam, and so does any path component equal to template_sam,
 * with or without a trailing "$". Returns NULL for a NULL or empty path.
 * Caller frees. */
char       *sbv_user_template_path       (const char *path,
                                          const char *template_sam,
                                          const char *new_sam);
/* Raw LDAP attributes — GHashTable<char*,GStrv>; takes/returns ownership */
GHashTable *sbv_user_get_ldap_attrs      (SbvUser *self);
void        sbv_user_set_ldap_attrs      (SbvUser *self, GHashTable *attrs);

/* Orders users for the list the way they are shown: by its display name, or cn when that is empty, then sAMAccountName. A
 * GCompareDataFunc for g_list_store_sort. */
gint sbv_user_compare_by_name (gconstpointer a, gconstpointer b, gpointer user_data);

G_END_DECLS
