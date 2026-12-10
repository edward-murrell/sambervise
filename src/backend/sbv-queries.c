#include "sbv-queries.h"

#include <glib/gstdio.h>

void
sbv_query_free (SbvQuery *query)
{
  if (!query) return;
  g_free (query->name);
  g_free (query->filter);
  g_free (query);
}

char *
sbv_queries_path (void)
{
  return g_build_filename (g_get_user_config_dir (), "sambervise", "queries.ini", NULL);
}

/* Orders queries by name, ignoring case. */
static gint
query_cmp (gconstpointer a, gconstpointer b)
{
  const SbvQuery *qa = *(SbvQuery * const *) a;
  const SbvQuery *qb = *(SbvQuery * const *) b;
  char *fa = g_utf8_casefold (qa->name, -1);
  char *fb = g_utf8_casefold (qb->name, -1);
  gint  r  = g_utf8_collate (fa, fb);
  g_free (fa);
  g_free (fb);
  return r;
}

GPtrArray *
sbv_queries_load (const char *path)
{
  GPtrArray *queries = g_ptr_array_new_with_free_func ((GDestroyNotify) sbv_query_free);
  GKeyFile  *kf      = g_key_file_new ();
  if (path && g_key_file_load_from_file (kf, path, G_KEY_FILE_NONE, NULL)) {
    /* Each query is a [Query N] group, so names can hold any character. */
    gchar **groups = g_key_file_get_groups (kf, NULL);
    for (gchar **g = groups; g && *g; g++) {
      char *name   = g_key_file_get_string (kf, *g, "name", NULL);
      char *filter = g_key_file_get_string (kf, *g, "filter", NULL);
      if (name && *name && filter && *filter) {
        SbvQuery *q = g_new0 (SbvQuery, 1);
        q->name   = g_steal_pointer (&name);
        q->filter = g_steal_pointer (&filter);
        g_ptr_array_add (queries, q);
      }
      g_free (name);
      g_free (filter);
    }
    g_strfreev (groups);
  }
  g_key_file_free (kf);
  g_ptr_array_sort (queries, query_cmp);
  return queries;
}

gboolean
sbv_queries_save (const char *path, GPtrArray *queries, GError **error)
{
  GKeyFile *kf = g_key_file_new ();
  for (guint i = 0; i < queries->len; i++) {
    SbvQuery *q     = g_ptr_array_index (queries, i);
    char     *group = g_strdup_printf ("Query %u", i + 1);
    g_key_file_set_string (kf, group, "name", q->name);
    g_key_file_set_string (kf, group, "filter", q->filter);
    g_free (group);
  }
  char *dir = g_path_get_dirname (path);
  g_mkdir_with_parents (dir, 0700);
  g_free (dir);
  gboolean ok = g_key_file_save_to_file (kf, path, error);
  g_key_file_free (kf);
  return ok;
}

/* Returns the index of the query called `name`, or -1. */
static gint
find_query (GPtrArray *queries, const char *name)
{
  for (guint i = 0; i < queries->len; i++)
    if (g_strcmp0 (((SbvQuery *) g_ptr_array_index (queries, i))->name, name) == 0)
      return (gint) i;
  return -1;
}

void
sbv_queries_upsert (GPtrArray *queries, const char *name, const char *filter)
{
  gint i = find_query (queries, name);
  if (i >= 0) {
    SbvQuery *q = g_ptr_array_index (queries, i);
    g_free (q->filter);
    q->filter = g_strdup (filter);
    return;
  }
  SbvQuery *q = g_new0 (SbvQuery, 1);
  q->name   = g_strdup (name);
  q->filter = g_strdup (filter);
  g_ptr_array_add (queries, q);
  g_ptr_array_sort (queries, query_cmp);
}

gboolean
sbv_queries_remove (GPtrArray *queries, const char *name)
{
  gint i = find_query (queries, name);
  if (i < 0) return FALSE;
  g_ptr_array_remove_index (queries, (guint) i);
  return TRUE;
}
