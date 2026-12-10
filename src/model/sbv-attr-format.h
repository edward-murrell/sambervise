#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Readable forms of raw LDAP attribute values, for the attribute dumps and
 * the Raw LDAP browser. No I/O. */

/* Turns one raw value into display text. SID attributes become
 * "S-1-5-21-…" and 16-byte GUID attributes become the dashed GUID form.
 * These are checked by name first, because SID bytes are often valid
 * UTF-8. Other valid UTF-8 is copied as is. Anything else becomes
 * "<binary N bytes>". Caller frees. */
char     *sbv_attr_value_text (const char   *attr,
                               const guint8 *data,
                               gsize         len);

/* TRUE for attributes the dumps show in a decoded binary form, such as
 * objectSid and objectGUID. The Raw LDAP browser makes these read-only,
 * since writing the decoded text back would corrupt them. */
gboolean  sbv_attr_is_binary  (const char *attr);

/* Formats a binary SID as "S-1-…". Returns NULL when `len` doesn't match
 * the SID's own sub-authority count. Caller frees. */
char     *sbv_sid_to_string   (const guint8 *data, gsize len);

/* Builds the SID for `rid` in the domain whose SID is `domain_sid`: one
 * more sub-authority on the end. Returns NULL when `domain_sid` isn't a
 * valid SID or already has 15 sub-authorities. Sets `out_len`. Caller
 * frees. */
guint8   *sbv_sid_append_rid  (const guint8 *domain_sid,
                               gsize         len,
                               guint32       rid,
                               gsize        *out_len);

/* A readable note for one text value, or NULL when there's nothing to
 * add. FILETIME attributes such as pwdLastSet become a local date and
 * time. Intervals such as maxPwdAge become "42 days". whenCreated and
 * other generalized times become a local date and time. Caller frees. */
char     *sbv_attr_note       (const char *attr,
                               const char *value);

/* Joins `vals` with "; " for display, with each value's note in
 * brackets after it. Returns an em dash when there are no values.
 * Caller frees. */
char     *sbv_attr_join_display (const char  *attr,
                                 char       **vals);

G_END_DECLS
