#include "sbv-search.h"

#include <stdio.h>
#include <string.h>

/* Trims and lower-cases search text so every panel matches the same way. */
char *
sbv_search_fold (const char *text)
{
  if (!text) return NULL;
  char *copy = g_strstrip (g_strdup (text));
  if (!*copy) {
    g_free (copy);
    return NULL;
  }
  char *folded = g_utf8_strdown (copy, -1);
  g_free (copy);
  return folded;
}

/* Case-insensitive substring match across a fixed set of fields. Walks
 * by count so one missing field can't stop the others being checked. */
gboolean
sbv_search_matches (const char *needle, const char *const *fields,
                    gsize n_fields)
{
  if (!needle) return TRUE;
  for (gsize i = 0; i < n_fields; i++) {
    if (!fields[i] || !*fields[i]) continue;
    char    *lower = g_utf8_strdown (fields[i], -1);
    gboolean hit   = strstr (lower, needle) != NULL;
    g_free (lower);
    if (hit) return TRUE;
  }
  return FALSE;
}

gint
sbv_name_compare (const char *a, const char *b)
{
  if (!a) a = "";
  if (!b) b = "";
  char *fa = g_utf8_casefold (a, -1);
  char *fb = g_utf8_casefold (b, -1);
  gint  c  = g_utf8_collate (fa, fb);
  g_free (fa);
  g_free (fb);
  return c != 0 ? c : strcmp (a, b);
}

#define FT_EPOCH_OFFSET 11644473600LL   /* seconds from 1601 to 1970 */
#define FT_PER_SEC      10000000LL
#define FT_PER_DAY      (86400LL * FT_PER_SEC)

gint64
sbv_filetime_now (void)
{
  return g_get_real_time () * 10 + FT_EPOCH_OFFSET * FT_PER_SEC;
}

gint64
sbv_gentime_to_filetime (const char *text)
{
  int y, mo, d, h, mi, s;
  if (!text || strlen (text) < 14 ||
      sscanf (text, "%4d%2d%2d%2d%2d%2d", &y, &mo, &d, &h, &mi, &s) != 6)
    return 0;
  GDateTime *dt = g_date_time_new_utc (y, mo, d, h, mi, s);
  if (!dt) return 0;
  gint64 unix_secs = g_date_time_to_unix (dt);
  g_date_time_unref (dt);
  return (unix_secs + FT_EPOCH_OFFSET) * FT_PER_SEC;
}

gboolean
sbv_search_inactive (gint64 last_logon, gint64 created, gint64 now, guint days)
{
  gint64 cutoff = now - (gint64) days * FT_PER_DAY;
  if (last_logon > 0 && last_logon != G_MAXINT64) return last_logon < cutoff;
  return created > 0 && created < cutoff;
}

gboolean
sbv_search_old_password (gint64 pwd_last_set, gint64 now, guint days)
{
  if (pwd_last_set <= 0 || pwd_last_set == G_MAXINT64) return FALSE;
  return pwd_last_set < now - (gint64) days * FT_PER_DAY;
}
