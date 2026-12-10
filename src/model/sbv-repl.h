#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Replication status as each DC records it. A DC keeps one repsFrom value
 * per partner it pulls a partition from, and one repsTo value per partner
 * it tells about changes. Both are on the partition's head object, are
 * not replicated, and use the repsFromToBlob layout from MS-DRSR. These
 * helpers decode them. Pure functions, no I/O. */

/* One partner link for one partition. */
typedef struct {
  char    *nc;              /* partition DN; set by the caller */
  gboolean inbound;         /* TRUE for repsFrom, FALSE for repsTo */
  char    *partner_guid;    /* the partner's NTDS Settings objectGUID */
  char    *partner_dns;     /* "<guid>._msdcs.<forest>", or NULL */
  char    *partner_name;    /* friendly name; set by the caller */
  guint32  failures;        /* consecutive failed attempts */
  gint64   last_success;    /* Unix time, 0 for never */
  gint64   last_attempt;    /* Unix time, 0 for never */
  guint32  result;          /* Windows error code of the last attempt */
  guint32  flags;           /* DRSUAPI replica flags */
} SbvReplLink;

void         sbv_repl_link_free   (SbvReplLink *link);

/* Decodes one repsFrom or repsTo value. Returns NULL when it is too
 * short or an unknown version. */
SbvReplLink *sbv_repl_link_parse  (const guint8 *data,
                                   gsize         len,
                                   gboolean      inbound);

/* Formats a little-endian binary GUID, as objectGUID holds it, in the
 * usual 8-4-4-4-12 form. `bytes` holds 16 bytes. Caller frees. */
char        *sbv_guid_to_string   (const guint8 *bytes);

/* TRUE when the link's last attempt failed. */
gboolean     sbv_repl_link_failing (const SbvReplLink *link);

/* Returns a short plain-English reason for a replication error code,
 * such as "access was denied" for 5, or NULL for
 * codes it doesn't know. Static string. */
const char  *sbv_repl_error_text  (guint32 code);

/* Says how long ago `then` was, relative to `now`, both Unix times:
 * "just now", "5 minutes ago", "3 hours ago" or "2 days ago". A time in
 * the future, from clock skew, counts as "just now". Caller frees. */
char        *sbv_repl_age_text    (gint64 then, gint64 now);

/* Returns a short name for a partition: "example.com" for the domain,
 * "Configuration", "Schema", "Domain DNS zones" or "Forest DNS zones".
 * Others come back as given. Caller frees. */
char        *sbv_repl_nc_label    (const char *nc);

/* Sorts links by partition, then inbound before outbound, then partner
 * name. A GCompareFunc for g_ptr_array_sort. */
gint         sbv_repl_link_compare (gconstpointer a, gconstpointer b);

G_END_DECLS
