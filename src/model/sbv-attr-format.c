#include "sbv-attr-format.h"
#include "sbv-repl.h"

#include <stdio.h>
#include <string.h>

#define FILETIME_EPOCH_OFFSET 11644473600LL   /* seconds from 1601 to 1970 */
#define TICKS_PER_SEC         10000000LL

/* Returns TRUE when `attr` matches one of `names`, ignoring case. */
static gboolean
attr_in (const char *attr, const char * const *names)
{
  for (guint i = 0; names[i]; i++)
    if (g_ascii_strcasecmp (attr, names[i]) == 0) return TRUE;
  return FALSE;
}

static const char * const SID_ATTRS[] = {
  "objectSid", "sIDHistory", "securityIdentifier", "tokenGroups",
  "tokenGroupsGlobalAndUniversal", "mS-DS-CreatorSID", NULL
};

static const char * const FILETIME_ATTRS[] = {
  "pwdLastSet", "lastLogon", "lastLogonTimestamp", "lastLogoff",
  "badPasswordTime", "lockoutTime", "accountExpires", "creationTime",
  "msDS-UserPasswordExpiryTimeComputed",
  "msDS-LastSuccessfulInteractiveLogonTime",
  "msDS-LastFailedInteractiveLogonTime", NULL
};

static const char * const INTERVAL_ATTRS[] = {
  "maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow",
  "forceLogoff", "msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge",
  "msDS-LockoutDuration", "msDS-LockoutObservationWindow", NULL
};

static const char * const GENTIME_ATTRS[] = {
  "whenCreated", "whenChanged", "dSCorePropagationData", NULL
};

/* TRUE for attributes that hold a 16-byte GUID, such as objectGUID and
 * schemaIDGUID. */
static gboolean
is_guid_attr (const char *attr)
{
  gsize n = strlen (attr);
  return (n >= 4 && g_ascii_strcasecmp (attr + n - 4, "GUID") == 0) ||
         g_ascii_strcasecmp (attr, "invocationId") == 0;
}

gboolean
sbv_attr_is_binary (const char *attr)
{
  return attr && (attr_in (attr, SID_ATTRS) || is_guid_attr (attr));
}

char *
sbv_sid_to_string (const guint8 *data, gsize len)
{
  if (!data || len < 8) return NULL;
  guint count = data[1];
  if (len != 8 + 4 * (gsize) count) return NULL;

  guint64 authority = 0;
  for (int i = 2; i < 8; i++) authority = (authority << 8) | data[i];

  GString *s = g_string_new (NULL);
  g_string_append_printf (s, "S-%u-%" G_GUINT64_FORMAT, data[0], authority);
  for (guint i = 0; i < count; i++) {
    const guint8 *p = data + 8 + 4 * i;
    guint32 sub = p[0] | (p[1] << 8) | (p[2] << 16) | ((guint32) p[3] << 24);
    g_string_append_printf (s, "-%u", sub);
  }
  return g_string_free (s, FALSE);
}

guint8 *
sbv_sid_append_rid (const guint8 *domain_sid, gsize len, guint32 rid, gsize *out_len)
{
  if (!domain_sid || len < 8) return NULL;
  guint count = domain_sid[1];
  if (len != 8 + 4 * (gsize) count || count >= 15) return NULL;

  guint8 *sid = g_malloc (len + 4);
  memcpy (sid, domain_sid, len);
  sid[1] = count + 1;
  sid[len]     = rid & 0xff;
  sid[len + 1] = (rid >> 8) & 0xff;
  sid[len + 2] = (rid >> 16) & 0xff;
  sid[len + 3] = (rid >> 24) & 0xff;
  *out_len = len + 4;
  return sid;
}

char *
sbv_attr_value_text (const char *attr, const guint8 *data, gsize len)
{
  if (attr && attr_in (attr, SID_ATTRS)) {
    char *sid = sbv_sid_to_string (data, len);
    if (sid) return sid;
  }
  if (attr && is_guid_attr (attr) && len == 16)
    return sbv_guid_to_string (data);
  if (g_utf8_validate ((const char *) data, (gssize) len, NULL))
    return g_strndup ((const char *) data, len);
  return g_strdup_printf ("<binary %" G_GSIZE_FORMAT " bytes>", len);
}

/* Parses a whole decimal integer. Returns FALSE on any other text. */
static gboolean
parse_int64 (const char *value, gint64 *out)
{
  if (!value || !*value) return FALSE;
  char  *end = NULL;
  gint64 v   = g_ascii_strtoll (value, &end, 10);
  if (!end || *end) return FALSE;
  *out = v;
  return TRUE;
}

/* Formats a UTC GDateTime as local "YYYY-MM-DD HH:MM:SS". Takes ownership. */
static char *
local_text (GDateTime *utc)
{
  if (!utc) return NULL;
  GDateTime *local = g_date_time_to_local (utc);
  char      *text  = g_date_time_format (local, "%Y-%m-%d %H:%M:%S");
  g_date_time_unref (local);
  g_date_time_unref (utc);
  return text;
}

/* Note for a FILETIME value (100 ns ticks since 1601, UTC). */
static char *
filetime_note (const char *attr, gint64 ft)
{
  if (ft == 0) {
    if (g_ascii_strcasecmp (attr, "pwdLastSet") == 0)
      return g_strdup ("must change at next logon");
    if (g_ascii_strcasecmp (attr, "lockoutTime") == 0)
      return g_strdup ("not locked out");
    return g_strdup ("never");
  }
  if (ft == G_MAXINT64 || ft < 0) return g_strdup ("never");

  gint64 unix_secs = ft / TICKS_PER_SEC - FILETIME_EPOCH_OFFSET;
  return local_text (g_date_time_new_from_unix_utc (unix_secs));
}

/* Appends "N unit" to `s`, with a plural "s" and a separating space. */
static void
append_unit (GString *s, gint64 n, const char *unit)
{
  if (n <= 0) return;
  if (s->len) g_string_append_c (s, ' ');
  g_string_append_printf (s, "%" G_GINT64_FORMAT " %s%s", n, unit, n == 1 ? "" : "s");
}

/* Note for an interval stored as negative 100 ns ticks. */
static char *
interval_note (gint64 ticks)
{
  if (ticks == G_MININT64) return g_strdup ("never");
  if (ticks == 0) return g_strdup ("none");

  gint64 secs = (ticks < 0 ? -ticks : ticks) / TICKS_PER_SEC;
  GString *s = g_string_new (NULL);
  append_unit (s, secs / 86400, "day");
  append_unit (s, secs % 86400 / 3600, "hour");
  append_unit (s, secs % 3600 / 60, "minute");
  append_unit (s, secs % 60, "second");
  if (!s->len) g_string_append (s, "under a second");
  return g_string_free (s, FALSE);
}

/* Note for an LDAP generalized time such as "20261210051447.0Z". */
static char *
gentime_note (const char *value)
{
  int y, mo, d, h, mi, sec;
  if (strlen (value) < 14 ||
      sscanf (value, "%4d%2d%2d%2d%2d%2d", &y, &mo, &d, &h, &mi, &sec) != 6)
    return NULL;
  if (y == 1601) return g_strdup ("never");
  return local_text (g_date_time_new_utc (y, mo, d, h, mi, sec));
}

char *
sbv_attr_note (const char *attr, const char *value)
{
  if (!attr || !value) return NULL;
  gint64 n;
  if (attr_in (attr, FILETIME_ATTRS))
    return parse_int64 (value, &n) ? filetime_note (attr, n) : NULL;
  if (attr_in (attr, INTERVAL_ATTRS))
    return parse_int64 (value, &n) ? interval_note (n) : NULL;
  if (attr_in (attr, GENTIME_ATTRS))
    return gentime_note (value);
  return NULL;
}

char *
sbv_attr_join_display (const char *attr, char **vals)
{
  if (!vals || !vals[0]) return g_strdup ("\xe2\x80\x94");
  GString *s = g_string_new (NULL);
  for (guint i = 0; vals[i]; i++) {
    if (i) g_string_append (s, "; ");
    g_string_append (s, vals[i]);
    char *note = sbv_attr_note (attr, vals[i]);
    if (note) g_string_append_printf (s, " (%s)", note);
    g_free (note);
  }
  return g_string_free (s, FALSE);
}
