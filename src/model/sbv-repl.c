#include "sbv-repl.h"

#include <string.h>

/* Byte offsets in a version 1 or 2 repsFromToBlob (MS-DRSR 5.164). The
 * two versions share this fixed part. Times are whole seconds since
 * 1601, and other_info is an offset from the start of the blob. */
#define OFF_VERSION     0
#define OFF_FAILURES    12
#define OFF_SUCCESS     16
#define OFF_ATTEMPT     24
#define OFF_RESULT      32
#define OFF_OTHER       36
#define OFF_OTHER_LEN   40
#define OFF_FLAGS       44
#define OFF_SOURCE_GUID 160
#define FIXED_LEN       208

/* Seconds from 1601-01-01 to 1970-01-01. */
#define EPOCH_DIFF      G_GINT64_CONSTANT (11644473600)

/* Reads a little-endian 32-bit value. */
static guint32
le32 (const guint8 *p)
{
  return (guint32) p[0] | ((guint32) p[1] << 8)
       | ((guint32) p[2] << 16) | ((guint32) p[3] << 24);
}

/* Reads a little-endian 64-bit value. */
static guint64
le64 (const guint8 *p)
{
  return (guint64) le32 (p) | ((guint64) le32 (p + 4) << 32);
}

/* Turns seconds since 1601 into Unix time. 0 stays 0, for "never". */
static gint64
to_unix (guint64 secs)
{
  if (secs == 0 || secs <= (guint64) EPOCH_DIFF) return 0;
  return (gint64) secs - EPOCH_DIFF;
}

void
sbv_repl_link_free (SbvReplLink *link)
{
  if (!link) return;
  g_free (link->nc);
  g_free (link->partner_guid);
  g_free (link->partner_dns);
  g_free (link->partner_name);
  g_free (link);
}

char *
sbv_guid_to_string (const guint8 *b)
{
  return g_strdup_printf ("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                          le32 (b), (guint) (b[4] | (b[5] << 8)),
                          (guint) (b[6] | (b[7] << 8)),
                          b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* Reads the DNS name from a version 1 other_info block: a 32-bit size,
 * then the name and a zero byte. Returns NULL when it doesn't fit.
 * Caller frees. */
static char *
read_dns_name (const guint8 *d, gsize len, guint32 off, guint32 info_len)
{
  if (off < FIXED_LEN || info_len < 5 || (gsize) off + info_len > len) return NULL;
  guint32 size = le32 (d + off);
  if (size == 0 || size > info_len - 4) return NULL;
  const char *name = (const char *) d + off + 4;
  gsize       n    = strnlen (name, size);
  return g_utf8_validate (name, (gssize) n, NULL) ? g_strndup (name, n) : NULL;
}

SbvReplLink *
sbv_repl_link_parse (const guint8 *d, gsize len, gboolean inbound)
{
  if (!d || len < FIXED_LEN) return NULL;
  guint32 version = le32 (d + OFF_VERSION);
  if (version != 1 && version != 2) return NULL;

  SbvReplLink *l = g_new0 (SbvReplLink, 1);
  l->inbound      = inbound;
  l->failures     = le32 (d + OFF_FAILURES);
  l->last_success = to_unix (le64 (d + OFF_SUCCESS));
  l->last_attempt = to_unix (le64 (d + OFF_ATTEMPT));
  l->result       = le32 (d + OFF_RESULT);
  l->flags        = le32 (d + OFF_FLAGS);
  l->partner_guid = sbv_guid_to_string (d + OFF_SOURCE_GUID);
  if (version == 1)
    l->partner_dns = read_dns_name (d, len, le32 (d + OFF_OTHER), le32 (d + OFF_OTHER_LEN));
  return l;
}

gboolean
sbv_repl_link_failing (const SbvReplLink *link)
{
  return link->result != 0;
}

const char *
sbv_repl_error_text (guint32 code)
{
  switch (code) {
    case 0:    return NULL;
    case 5:    return "access was denied";
    case 58:   return "the partner couldn't carry out the request";
    case 1256: return "the partner isn't reachable on the network";
    case 1311: return "no logon server was available to check the DC's credentials";
    case 1396: return "the partner's Kerberos name didn't match";
    case 1722: return "the partner's RPC service isn't reachable";
    case 1727: return "the RPC call to the partner failed";
    case 1753: return "no RPC endpoint was found on the partner";
    case 1908: return "the domain controller couldn't be found";
    case 8418: return "replication was stopped because of a schema mismatch";
    case 8446: return "the partner ran out of memory";
    case 8452: return "the naming context is being removed or isn't replicated";
    case 8453: return "replication access was denied";
    case 8456: return "the source DC is refusing replication requests";
    case 8457: return "the destination DC is refusing replication requests";
    case 8524: return "the partner's name couldn't be found in DNS";
    case 8606: return "an object arrived without required attributes";
    case 8614: return "the DC has been out of contact longer than the tombstone lifetime";
    default:   return NULL;
  }
}

gint
sbv_repl_link_compare (gconstpointer a, gconstpointer b)
{
  const SbvReplLink *x = *(SbvReplLink * const *) a;
  const SbvReplLink *y = *(SbvReplLink * const *) b;
  int c = g_ascii_strcasecmp (x->nc ? x->nc : "", y->nc ? y->nc : "");
  if (c) return c;
  if (x->inbound != y->inbound) return x->inbound ? -1 : 1;
  return g_ascii_strcasecmp (x->partner_name ? x->partner_name : "",
                             y->partner_name ? y->partner_name : "");
}

char *
sbv_repl_age_text (gint64 then, gint64 now)
{
  gint64 d = now - then;
  if (d < 60) return g_strdup ("just now");
  if (d < 3600) {
    gint64 m = d / 60;
    return g_strdup_printf ("%" G_GINT64_FORMAT " %s ago", m, m == 1 ? "minute" : "minutes");
  }
  if (d < 86400) {
    gint64 h = d / 3600;
    return g_strdup_printf ("%" G_GINT64_FORMAT " %s ago", h, h == 1 ? "hour" : "hours");
  }
  gint64 days = d / 86400;
  return g_strdup_printf ("%" G_GINT64_FORMAT " %s ago", days, days == 1 ? "day" : "days");
}

/* Returns TRUE when `dn` starts with the RDN `rdn`, such as
 * "CN=Schema", followed by a comma. */
static gboolean
starts_with_rdn (const char *dn, const char *rdn)
{
  gsize n = strlen (rdn);
  return g_ascii_strncasecmp (dn, rdn, n) == 0 && dn[n] == ',';
}

char *
sbv_repl_nc_label (const char *nc)
{
  if (!nc) return g_strdup ("");
  if (starts_with_rdn (nc, "CN=Schema"))         return g_strdup ("Schema");
  if (starts_with_rdn (nc, "CN=Configuration"))  return g_strdup ("Configuration");
  if (starts_with_rdn (nc, "DC=DomainDnsZones")) return g_strdup ("Domain DNS zones");
  if (starts_with_rdn (nc, "DC=ForestDnsZones")) return g_strdup ("Forest DNS zones");

  /* A DN made only of DC= parts is a domain: show it as a DNS name. */
  char   **parts = g_strsplit (nc, ",", -1);
  GString *dns   = g_string_new (NULL);
  gboolean all_dc = TRUE;
  for (char **p = parts; *p && all_dc; p++) {
    char *t = g_strstrip (*p);
    if (g_ascii_strncasecmp (t, "DC=", 3) != 0 || !t[3]) {
      all_dc = FALSE;
      break;
    }
    if (dns->len) g_string_append_c (dns, '.');
    g_string_append (dns, t + 3);
  }
  g_strfreev (parts);
  if (all_dc && dns->len) return g_string_free (dns, FALSE);
  g_string_free (dns, TRUE);
  return g_strdup (nc);
}
