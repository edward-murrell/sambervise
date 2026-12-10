#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Folds search text for matching: trims spaces and lower-cases it.
 * Returns NULL when nothing is left, which means "match everything".
 * Caller frees. */
char     *sbv_search_fold    (const char *text);

/* Returns TRUE when needle is NULL, or when any of the n_fields fields
 * contains it, ignoring case. NULL fields are skipped. needle must come
 * from sbv_search_fold. */
gboolean  sbv_search_matches (const char        *needle,
                              const char *const *fields,
                              gsize              n_fields);

/* Orders two names for display: by Unicode collation, ignoring case,
 * then byte order so the result is stable. NULL sorts as "". */
gint      sbv_name_compare   (const char *a,
                              const char *b);

/* The current time as a FILETIME (100 ns ticks since 1601, UTC). */
gint64    sbv_filetime_now   (void);

/* Converts an LDAP generalized time such as "20261210051447.0Z" to a
 * FILETIME. Returns 0 when it can't parse it. */
gint64    sbv_gentime_to_filetime (const char *text);

/* TRUE when an account hasn't logged on in `days` days. One that never
 * logged on counts once it is `days` old, so new accounts don't show.
 * All times are FILETIMEs, 0 when unknown. */
gboolean  sbv_search_inactive     (gint64 last_logon,
                                   gint64 created,
                                   gint64 now,
                                   guint  days);

/* TRUE when a password was last set more than `days` days ago. 0, which
 * means "must change at next logon", doesn't count. */
gboolean  sbv_search_old_password (gint64 pwd_last_set,
                                   gint64 now,
                                   guint  days);

G_END_DECLS
