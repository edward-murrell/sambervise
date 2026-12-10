#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Saved LDAP filters for the Raw LDAP browser. They live in
 * ~/.config/sambervise/queries.ini and are shared by every profile. */

/* One saved filter. */
typedef struct {
  char *name;
  char *filter;
} SbvQuery;

void       sbv_query_free     (SbvQuery *query);

/* Returns the default file path. Caller frees. */
char      *sbv_queries_path   (void);

/* Reads the saved filters from `path`, sorted by name. A missing or
 * unreadable file gives an empty array. The array frees its items. */
GPtrArray *sbv_queries_load   (const char *path);

/* Writes `queries` to `path`, creating its directory. */
gboolean   sbv_queries_save   (const char  *path,
                               GPtrArray   *queries,
                               GError     **error);

/* Adds a filter called `name`, or replaces the filter of the one with
 * that name. Keeps the array sorted by name. */
void       sbv_queries_upsert (GPtrArray  *queries,
                               const char *name,
                               const char *filter);

/* Removes the filter called `name`. Returns FALSE when there is none. */
gboolean   sbv_queries_remove (GPtrArray  *queries,
                               const char *name);

G_END_DECLS
