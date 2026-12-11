#include "sbv-dns-record.h"
#include "../sbv-error.h"

#include <arpa/inet.h>
#include <gio/gio.h>
#include <string.h>

/* Layout of the fixed header before the record data (MS-DNSP 2.3.2.2).
 * Everything is little-endian except the TTL, which is big-endian. */
#define HDR_LEN 24

/* Reads a little-endian 16-bit value. */
static guint16
le16 (const guint8 *p)
{
  return (guint16) (p[0] | (p[1] << 8));
}

/* Reads a little-endian 32-bit value. */
static guint32
le32 (const guint8 *p)
{
  return (guint32) p[0] | ((guint32) p[1] << 8)
       | ((guint32) p[2] << 16) | ((guint32) p[3] << 24);
}

/* Reads a big-endian 16-bit value. */
static guint16
be16 (const guint8 *p)
{
  return (guint16) ((p[0] << 8) | p[1]);
}

/* Reads a big-endian 32-bit value. */
static guint32
be32 (const guint8 *p)
{
  return ((guint32) p[0] << 24) | ((guint32) p[1] << 16)
       | ((guint32) p[2] << 8)  |  (guint32) p[3];
}

/* Writes a big-endian 32-bit value. */
static void
put_be32 (guint8 *p, guint32 v)
{
  p[0] = (guint8) (v >> 24);
  p[1] = (guint8) (v >> 16);
  p[2] = (guint8) (v >> 8);
  p[3] = (guint8) v;
}

/* Writes a little-endian 32-bit value. */
static void
put_le32 (guint8 *p, guint32 v)
{
  p[0] = (guint8) v;
  p[1] = (guint8) (v >> 8);
  p[2] = (guint8) (v >> 16);
  p[3] = (guint8) (v >> 24);
}

/* Decodes a DNS_COUNT_NAME at `*pos`: length, label count, then
 * length-prefixed labels and a zero byte. Advances `*pos`. Returns the
 * dotted name, or NULL when malformed. Caller frees. */
static char *
read_count_name (const guint8 *d, gsize len, gsize *pos)
{
  if (*pos + 2 > len) return NULL;
  guint8 count = d[*pos + 1];
  gsize  p     = *pos + 2;

  GString *out = g_string_new (NULL);
  for (guint i = 0; i < count; i++) {
    if (p >= len) goto bad;
    guint8 l = d[p++];
    if (p + l > len) goto bad;
    if (out->len) g_string_append_c (out, '.');
    g_string_append_len (out, (const char *) d + p, l);
    p += l;
  }
  if (p >= len || d[p] != 0) goto bad;
  *pos = p + 1;
  return g_string_free (out, FALSE);

bad:
  g_string_free (out, TRUE);
  return NULL;
}

/* Appends `name` as a DNS_COUNT_NAME. The name must have passed
 * sbv_dns_name_valid. */
static void
append_count_name (GByteArray *buf, const char *name)
{
  char  *trimmed = g_strdup (name);
  gsize  n       = strlen (trimmed);
  if (n && trimmed[n - 1] == '.') trimmed[--n] = '\0';

  char  **labels = g_strsplit (trimmed, ".", -1);
  guint8  count  = (guint8) g_strv_length (labels);
  guint8  total  = (guint8) (n + 2);   /* labels + length bytes + final zero */
  g_byte_array_append (buf, &total, 1);
  g_byte_array_append (buf, &count, 1);
  for (char **l = labels; *l; l++) {
    guint8 ll = (guint8) strlen (*l);
    g_byte_array_append (buf, &ll, 1);
    g_byte_array_append (buf, (const guint8 *) *l, ll);
  }
  guint8 zero = 0;
  g_byte_array_append (buf, &zero, 1);
  g_strfreev (labels);
  g_free (trimmed);
}

/* Formats data the decoder doesn't understand as hex. Caller frees. */
static char *
hex_string (const guint8 *d, gsize len)
{
  GString *s = g_string_new (NULL);
  for (gsize i = 0; i < len; i++) g_string_append_printf (s, "%02x", d[i]);
  return g_string_free (s, FALSE);
}

/* Turns the data part of a record into display text. Returns NULL when
 * it is malformed. Caller frees. */
static char *
data_text (guint16 type, const guint8 *d, gsize len)
{
  gsize pos = 0;
  switch (type) {
    case SBV_DNS_TYPE_A: {
      if (len != 4) return NULL;
      char buf[INET_ADDRSTRLEN];
      return inet_ntop (AF_INET, d, buf, sizeof buf) ? g_strdup (buf) : NULL;
    }
    case SBV_DNS_TYPE_AAAA: {
      if (len != 16) return NULL;
      char buf[INET6_ADDRSTRLEN];
      return inet_ntop (AF_INET6, d, buf, sizeof buf) ? g_strdup (buf) : NULL;
    }
    case SBV_DNS_TYPE_NS:
    case SBV_DNS_TYPE_CNAME:
    case SBV_DNS_TYPE_PTR:
      return read_count_name (d, len, &pos);
    case SBV_DNS_TYPE_MX: {
      if (len < 2) return NULL;
      pos = 2;
      char *host = read_count_name (d, len, &pos);
      if (!host) return NULL;
      char *s = g_strdup_printf ("%u %s", be16 (d), host);
      g_free (host);
      return s;
    }
    case SBV_DNS_TYPE_SRV: {
      if (len < 6) return NULL;
      pos = 6;
      char *host = read_count_name (d, len, &pos);
      if (!host) return NULL;
      char *s = g_strdup_printf ("%u %u %u %s", be16 (d), be16 (d + 2),
                                 be16 (d + 4), host);
      g_free (host);
      return s;
    }
    case SBV_DNS_TYPE_SOA: {
      if (len < 20) return NULL;
      pos = 20;
      char *mname = read_count_name (d, len, &pos);
      char *rname = mname ? read_count_name (d, len, &pos) : NULL;
      char *s = rname
        ? g_strdup_printf ("%s %s serial %u refresh %u retry %u expire %u minimum %u",
                           mname, rname, be32 (d), be32 (d + 4), be32 (d + 8),
                           be32 (d + 12), be32 (d + 16))
        : NULL;
      g_free (mname);
      g_free (rname);
      return s;
    }
    case SBV_DNS_TYPE_TXT: {
      GString *s = g_string_new (NULL);
      while (pos < len) {
        guint8 l = d[pos++];
        if (pos + l > len) {
          g_string_free (s, TRUE);
          return NULL;
        }
        if (s->len) g_string_append_c (s, ' ');
        g_string_append_c (s, '"');
        for (guint i = 0; i < l; i++) {
          char c = (char) d[pos + i];
          if (c == '"' || c == '\\') g_string_append_c (s, '\\');
          g_string_append_c (s, c);
        }
        g_string_append_c (s, '"');
        pos += l;
      }
      return g_string_free (s, FALSE);
    }
    case SBV_DNS_TYPE_TOMBSTONE:
      return g_strdup ("(deleted)");
    default:
      return hex_string (d, len);
  }
}

void
sbv_dns_record_free (SbvDnsRecord *record)
{
  if (!record) return;
  g_free (record->value);
  g_clear_pointer (&record->raw, g_bytes_unref);
  g_free (record);
}

SbvDnsRecord *
sbv_dns_record_parse (const guint8 *data, gsize len)
{
  if (!data || len < HDR_LEN) return NULL;

  gsize data_len = le16 (data);
  if (HDR_LEN + data_len > len) return NULL;

  SbvDnsRecord *r = g_new0 (SbvDnsRecord, 1);
  r->type      = le16 (data + 2);
  r->rank      = data[5];
  r->serial    = le32 (data + 8);
  r->ttl       = be32 (data + 12);
  r->timestamp = le32 (data + 20);
  r->value     = data_text (r->type, data + HDR_LEN, data_len);
  if (!r->value) {
    sbv_dns_record_free (r);
    return NULL;
  }
  r->raw = g_bytes_new (data, len);
  return r;
}

char *
sbv_dns_type_name (guint16 type)
{
  switch (type) {
    case SBV_DNS_TYPE_A:     return g_strdup ("A");
    case SBV_DNS_TYPE_NS:    return g_strdup ("NS");
    case SBV_DNS_TYPE_CNAME: return g_strdup ("CNAME");
    case SBV_DNS_TYPE_SOA:   return g_strdup ("SOA");
    case SBV_DNS_TYPE_PTR:   return g_strdup ("PTR");
    case SBV_DNS_TYPE_MX:    return g_strdup ("MX");
    case SBV_DNS_TYPE_TXT:   return g_strdup ("TXT");
    case SBV_DNS_TYPE_AAAA:  return g_strdup ("AAAA");
    case SBV_DNS_TYPE_SRV:   return g_strdup ("SRV");
    default:                 return g_strdup_printf ("TYPE%u", type);
  }
}

gboolean
sbv_dns_type_editable (guint16 type)
{
  switch (type) {
    case SBV_DNS_TYPE_A:
    case SBV_DNS_TYPE_AAAA:
    case SBV_DNS_TYPE_CNAME:
    case SBV_DNS_TYPE_PTR:
    case SBV_DNS_TYPE_NS:
    case SBV_DNS_TYPE_MX:
    case SBV_DNS_TYPE_SRV:
    case SBV_DNS_TYPE_TXT:
      return TRUE;
    default:
      return FALSE;
  }
}

gboolean
sbv_dns_name_valid (const char *name, gboolean allow_at)
{
  if (!name || !*name) return FALSE;
  if (strcmp (name, "@") == 0) return allow_at;

  gsize n = strlen (name);
  if (name[n - 1] == '.') n--;
  if (n == 0 || n > 253) return FALSE;

  gsize label = 0;
  for (gsize i = 0; i < n; i++) {
    char c = name[i];
    if (c == '.') {
      if (label == 0) return FALSE;
      label = 0;
      continue;
    }
    if ((guchar) c <= ' ' || c == '\\' || c == '"' || c == '@') return FALSE;
    if (++label > 63) return FALSE;
  }
  return label > 0;
}

/* Appends a big-endian 16-bit value. */
static void
append_be16 (GByteArray *buf, guint16 v)
{
  guint8 b[2] = { (guint8) (v >> 8), (guint8) v };
  g_byte_array_append (buf, b, 2);
}

/* Reads a whole number from 0 to 65535 at `*p` and skips the spaces
 * after it. Returns FALSE when there isn't one. */
static gboolean
take_u16 (const char **p, guint16 *out)
{
  const char *s = *p;
  if (!g_ascii_isdigit (*s)) return FALSE;
  guint v = 0;
  while (g_ascii_isdigit (*s)) {
    v = v * 10 + (guint) (*s++ - '0');
    if (v > 65535) return FALSE;
  }
  if (*s && *s != ' ' && *s != '\t') return FALSE;
  while (*s == ' ' || *s == '\t') s++;
  *p  = s;
  *out = (guint16) v;
  return TRUE;
}

/* Copies a host name with any spaces around it removed. Returns NULL
 * when it isn't a valid name. Caller frees. */
static char *
take_host (const char *p)
{
  char *h = g_strstrip (g_strdup (p));
  if (!sbv_dns_name_valid (h, FALSE)) {
    g_free (h);
    return NULL;
  }
  return h;
}

/* Appends TXT text as length-prefixed strings. Text that starts with a
 * quote is one or more quoted strings, where \" and \\ stand for a quote
 * and a backslash. Other text is one string, split every 255 bytes.
 * Returns FALSE with `*why` set when the quotes don't match up. */
static gboolean
append_txt (GByteArray *buf, const char *text, const char **why)
{
  const char *p = text;
  while (*p == ' ' || *p == '\t') p++;
  if (!*p) {
    *why = "Enter the text.";
    return FALSE;
  }

  if (*p != '"') {
    char  *t = g_strstrip (g_strdup (p));
    gsize  n = strlen (t);
    for (gsize off = 0; off < n; off += 255) {
      guint8 l = (guint8) MIN (255, n - off);
      g_byte_array_append (buf, &l, 1);
      g_byte_array_append (buf, (const guint8 *) t + off, l);
    }
    g_free (t);
    return TRUE;
  }

  while (*p) {
    if (*p != '"') {
      *why = "Put each string in quotes, separated by spaces.";
      return FALSE;
    }
    p++;
    GString *s = g_string_new (NULL);
    while (*p && *p != '"') {
      if (*p == '\\' && p[1]) p++;
      g_string_append_c (s, *p++);
    }
    if (*p != '"') {
      g_string_free (s, TRUE);
      *why = "A quoted string has no closing quote.";
      return FALSE;
    }
    p++;
    if (s->len > 255) {
      g_string_free (s, TRUE);
      *why = "Each quoted string can be at most 255 bytes.";
      return FALSE;
    }
    guint8 l = (guint8) s->len;
    g_byte_array_append (buf, &l, 1);
    g_byte_array_append (buf, (const guint8 *) s->str, l);
    g_string_free (s, TRUE);
    if (*p && *p != ' ' && *p != '\t') {
      *why = "Put a space between quoted strings.";
      return FALSE;
    }
    while (*p == ' ' || *p == '\t') p++;
  }
  return TRUE;
}

GBytes *
sbv_dns_record_build (guint16 type, const char *value, guint32 ttl,
                      guint32 serial, GError **error)
{
  GByteArray *buf = g_byte_array_sized_new (64);
  guint8      hdr[HDR_LEN] = { 0 };
  g_byte_array_append (buf, hdr, HDR_LEN);

  const char *v = value ? value : "";
  while (*v == ' ') v++;

  switch (type) {
    case SBV_DNS_TYPE_A: {
      guint8 a[4];
      if (inet_pton (AF_INET, v, a) != 1) goto bad_value;
      g_byte_array_append (buf, a, 4);
      break;
    }
    case SBV_DNS_TYPE_AAAA: {
      guint8 a[16];
      if (inet_pton (AF_INET6, v, a) != 1) goto bad_value;
      g_byte_array_append (buf, a, 16);
      break;
    }
    case SBV_DNS_TYPE_CNAME:
    case SBV_DNS_TYPE_PTR:
    case SBV_DNS_TYPE_NS: {
      char *host = take_host (v);
      if (!host) goto bad_value;
      append_count_name (buf, host);
      g_free (host);
      break;
    }
    case SBV_DNS_TYPE_MX: {
      const char *p = v;
      guint16     pref;
      char       *host = take_u16 (&p, &pref) ? take_host (p) : NULL;
      if (!host) goto bad_value;
      append_be16 (buf, pref);
      append_count_name (buf, host);
      g_free (host);
      break;
    }
    case SBV_DNS_TYPE_SRV: {
      const char *p = v;
      guint16     prio, weight, port;
      char       *host = take_u16 (&p, &prio) && take_u16 (&p, &weight)
                         && take_u16 (&p, &port) ? take_host (p) : NULL;
      if (!host) goto bad_value;
      append_be16 (buf, prio);
      append_be16 (buf, weight);
      append_be16 (buf, port);
      append_count_name (buf, host);
      g_free (host);
      break;
    }
    case SBV_DNS_TYPE_TXT: {
      const char *why = NULL;
      if (!append_txt (buf, v, &why)) {
        g_byte_array_free (buf, TRUE);
        g_set_error_literal (error, SBV_ERROR, SBV_ERROR_LDAP, why);
        return NULL;
      }
      if (buf->len - HDR_LEN > 65535) {
        g_byte_array_free (buf, TRUE);
        g_set_error_literal (error, SBV_ERROR, SBV_ERROR_LDAP, "The text is too long.");
        return NULL;
      }
      break;
    }
    default:
      g_byte_array_free (buf, TRUE);
      g_set_error (error, SBV_ERROR, SBV_ERROR_LDAP,
                   "Sambervise can't edit this record type yet.");
      return NULL;
  }

  guint8 *h        = buf->data;
  guint16 data_len = (guint16) (buf->len - HDR_LEN);
  h[0] = (guint8) data_len;
  h[1] = (guint8) (data_len >> 8);
  h[2] = (guint8) type;
  h[3] = (guint8) (type >> 8);
  h[4] = 5;                        /* version */
  h[5] = SBV_DNS_RANK_ZONE;
  put_le32 (h + 8, serial);
  put_be32 (h + 12, ttl);
  return g_byte_array_free_to_bytes (buf);

bad_value:
  g_byte_array_free (buf, TRUE);
  g_set_error_literal (error, SBV_ERROR, SBV_ERROR_LDAP,
      type == SBV_DNS_TYPE_A    ? "Enter an IPv4 address, such as 192.168.1.10."
    : type == SBV_DNS_TYPE_AAAA ? "Enter an IPv6 address, such as fd00::10."
    : type == SBV_DNS_TYPE_MX   ? "Enter a preference and a mail server, such as "
                                  "\"10 mail.example.com\"."
    : type == SBV_DNS_TYPE_SRV  ? "Enter priority, weight, port and target, such as "
                                  "\"0 100 389 dc1.example.com\"."
                                : "Enter a host name, such as host.example.com.");
  return NULL;
}

const char *
sbv_dns_value_format (guint16 type)
{
  switch (type) {
    case SBV_DNS_TYPE_A:     return "An IPv4 address.";
    case SBV_DNS_TYPE_AAAA:  return "An IPv6 address.";
    case SBV_DNS_TYPE_CNAME: return "The host name this name is an alias for.";
    case SBV_DNS_TYPE_PTR:   return "The host name this address belongs to.";
    case SBV_DNS_TYPE_NS:    return "The host name of a name server for this name.";
    case SBV_DNS_TYPE_MX:    return "Preference, then mail server. Lower preferences are tried first.";
    case SBV_DNS_TYPE_SRV:   return "Priority, weight, port, then target host.";
    case SBV_DNS_TYPE_TXT:   return "Plain text, or several \"quoted\" \"strings\".";
    default:                 return "";
  }
}

char *
sbv_dns_value_hint (guint16 type, const char *sample)
{
  if (type == SBV_DNS_TYPE_A) {
    guint8 a[4];
    if (sample && inet_pton (AF_INET, sample, a) == 1)
      return g_strdup_printf ("%u.%u.%u.x", a[0], a[1], a[2]);
    return g_strdup ("192.168.1.10");
  }
  if (type == SBV_DNS_TYPE_AAAA) {
    guint8 a[16];
    if (sample && inet_pton (AF_INET6, sample, a) == 1)
      return g_strdup_printf ("%x:%x:%x:%x::x",
                              (a[0] << 8) | a[1], (a[2] << 8) | a[3],
                              (a[4] << 8) | a[5], (a[6] << 8) | a[7]);
    return g_strdup ("fd00::10");
  }
  switch (type) {
    case SBV_DNS_TYPE_MX:  return g_strdup ("10 mail.example.com");
    case SBV_DNS_TYPE_SRV: return g_strdup ("0 100 389 dc1.example.com");
    case SBV_DNS_TYPE_TXT: return g_strdup ("v=spf1 mx -all");
    case SBV_DNS_TYPE_NS:  return g_strdup ("ns1.example.com");
    default:               return g_strdup ("host.example.com");
  }
}

GBytes *
sbv_dns_record_with_stamp (GBytes *raw, guint32 serial, guint32 timestamp)
{
  gsize         len = 0;
  const guint8 *src = raw ? g_bytes_get_data (raw, &len) : NULL;
  if (!src || len < HDR_LEN) return NULL;
  guint8 *d = g_memdup2 (src, len);
  put_le32 (d + 8, serial);
  put_le32 (d + 20, timestamp);
  return g_bytes_new_take (d, len);
}

guint32
sbv_dns_timestamp_now (void)
{
  return (guint32) ((g_get_real_time () / G_USEC_PER_SEC + 11644473600LL) / 3600);
}

gboolean
sbv_dns_soa_serial (GBytes *raw, guint32 *serial)
{
  gsize         len = 0;
  const guint8 *d   = raw ? g_bytes_get_data (raw, &len) : NULL;
  if (!d || len < HDR_LEN + 20 || le16 (d + 2) != SBV_DNS_TYPE_SOA) return FALSE;
  *serial = be32 (d + HDR_LEN);
  return TRUE;
}

GBytes *
sbv_dns_soa_with_serial (GBytes *raw, guint32 serial)
{
  guint32 old;
  if (!sbv_dns_soa_serial (raw, &old)) return NULL;

  gsize         len = 0;
  const guint8 *src = g_bytes_get_data (raw, &len);
  guint8       *d   = g_memdup2 (src, len);
  put_le32 (d + 8, serial);
  put_be32 (d + HDR_LEN, serial);
  return g_bytes_new_take (d, len);
}

gboolean
sbv_dns_prop_dword (const guint8 *data, gsize len, guint32 *id, guint32 *value)
{
  *id = *value = 0;
  if (!data || len < 20) return FALSE;
  guint32 data_len = le32 (data);
  *id = le32 (data + 16);
  if (data_len >= 4 && len >= 24) *value = le32 (data + 20);
  return TRUE;
}

GBytes *
sbv_dns_prop_build_dword (guint32 id, guint32 value)
{
  /* Header, four data bytes, then the empty name as samba-tool writes it. */
  guint8 *d = g_malloc0 (28);
  put_le32 (d, 4);
  put_le32 (d + 12, 1);
  put_le32 (d + 16, id);
  put_le32 (d + 20, value);
  return g_bytes_new_take (d, 28);
}

gboolean
sbv_dns_soa_parse (GBytes *raw, SbvDnsSoa *out)
{
  memset (out, 0, sizeof *out);
  guint32 serial;
  if (!sbv_dns_soa_serial (raw, &serial)) return FALSE;

  gsize         len = 0;
  const guint8 *h   = g_bytes_get_data (raw, &len);
  const guint8 *d   = h + HDR_LEN;
  gsize         dl  = len - HDR_LEN;
  gsize         pos = 20;
  out->mname = read_count_name (d, dl, &pos);
  out->rname = out->mname ? read_count_name (d, dl, &pos) : NULL;
  if (!out->rname) {
    sbv_dns_soa_clear (out);
    return FALSE;
  }
  out->serial  = serial;
  out->refresh = be32 (d + 4);
  out->retry   = be32 (d + 8);
  out->expire  = be32 (d + 12);
  out->minimum = be32 (d + 16);
  out->ttl     = be32 (h + 12);
  return TRUE;
}

void
sbv_dns_soa_clear (SbvDnsSoa *soa)
{
  g_free (soa->mname);
  g_free (soa->rname);
  memset (soa, 0, sizeof *soa);
}

GBytes *
sbv_dns_soa_replace (GBytes *old, const SbvDnsSoa *soa)
{
  guint32 serial;
  if (!sbv_dns_soa_serial (old, &serial)) return NULL;
  if (!sbv_dns_name_valid (soa->mname, FALSE) || !sbv_dns_name_valid (soa->rname, FALSE))
    return NULL;

  GBytes *fresh = sbv_dns_soa_build (soa->mname, soa->rname, soa->serial,
                                     soa->refresh, soa->retry, soa->expire,
                                     soa->minimum, soa->ttl);
  gsize   flen  = 0;
  guint8 *f     = g_bytes_unref_to_data (fresh, &flen);

  /* Keep the old header apart from the length, serial and TTL. */
  const guint8 *o = g_bytes_get_data (old, NULL);
  f[4] = o[4];
  f[5] = o[5];
  f[6] = o[6];
  f[7] = o[7];
  memcpy (f + 16, o + 16, 8);
  return g_bytes_new_take (f, flen);
}

GBytes *
sbv_dns_soa_build (const char *mname, const char *rname, guint32 serial,
                   guint32 refresh, guint32 retry, guint32 expire,
                   guint32 minimum, guint32 ttl)
{
  GByteArray *buf = g_byte_array_sized_new (96);
  guint8      hdr[HDR_LEN] = { 0 };
  g_byte_array_append (buf, hdr, HDR_LEN);

  guint8 nums[20];
  put_be32 (nums,      serial);
  put_be32 (nums + 4,  refresh);
  put_be32 (nums + 8,  retry);
  put_be32 (nums + 12, expire);
  put_be32 (nums + 16, minimum);
  g_byte_array_append (buf, nums, sizeof nums);
  append_count_name (buf, mname);
  append_count_name (buf, rname);

  guint8 *h        = buf->data;
  guint16 data_len = (guint16) (buf->len - HDR_LEN);
  h[0] = (guint8) data_len;
  h[1] = (guint8) (data_len >> 8);
  h[2] = SBV_DNS_TYPE_SOA;
  h[4] = 5;
  h[5] = SBV_DNS_RANK_ZONE;
  put_le32 (h + 8, serial);
  put_be32 (h + 12, ttl);
  return g_byte_array_free_to_bytes (buf);
}

/* Turns a network such as 192.168.9.0/24 into its reverse zone name.
 * Returns NULL with `*error` set when it isn't a network on a whole
 * octet (IPv4) or nibble (IPv6). Caller frees. */
static char *
reverse_zone (const char *text, char **error)
{
  GInetAddressMask *mask = g_inet_address_mask_new_from_string (text, NULL);
  if (!mask) {
    *error = g_strdup ("Use a network such as 192.168.9.0/24, with no host bits set.");
    return NULL;
  }
  GInetAddress *addr  = g_inet_address_mask_get_address (mask);
  guint         len   = g_inet_address_mask_get_length (mask);
  const guint8 *bytes = g_inet_address_to_bytes (addr);
  gboolean      v4    = g_inet_address_get_family (addr) == G_SOCKET_FAMILY_IPV4;
  GString      *out   = g_string_new (NULL);

  if (v4 && (len == 0 || len % 8 != 0 || len > 24)) {
    *error = g_strdup ("An IPv4 reverse zone needs a /8, /16 or /24 network.");
  } else if (!v4 && (len == 0 || len % 4 != 0 || len > 124)) {
    *error = g_strdup ("An IPv6 reverse zone needs a prefix length that is a "
                       "multiple of 4, such as /48 or /64.");
  } else if (v4) {
    for (int i = (int) len / 8 - 1; i >= 0; i--)
      g_string_append_printf (out, "%u.", bytes[i]);
    g_string_append (out, "in-addr.arpa");
  } else {
    for (int i = (int) len / 4 - 1; i >= 0; i--) {
      guint8 b = bytes[i / 2];
      g_string_append_printf (out, "%x.", i % 2 ? b & 0x0F : b >> 4);
    }
    g_string_append (out, "ip6.arpa");
  }
  g_object_unref (mask);
  if (*error) {
    g_string_free (out, TRUE);
    return NULL;
  }
  return g_string_free (out, FALSE);
}

char *
sbv_dns_zone_name_normalise (const char *text, char **error)
{
  *error = NULL;
  char *t = g_strstrip (g_ascii_strdown (text ? text : "", -1));
  gsize n = strlen (t);
  if (n && t[n - 1] == '.') t[--n] = '\0';

  char *out = NULL;
  if (n == 0)
    *error = g_strdup ("Enter a zone name, such as example.com, or a network "
                       "such as 192.168.9.0/24.");
  else if (strchr (t, '/'))
    out = reverse_zone (t, error);
  else if (!sbv_dns_name_valid (t, FALSE) || t[0] == '.')
    *error = g_strdup_printf ("\"%s\" isn't a valid zone name.", t);
  else
    out = g_strdup (t);
  g_free (t);
  return out;
}

/* Builds the full reverse lookup name for an address, without a trailing
 * dot. Returns NULL for anything that isn't an IPv4 or IPv6 address. */
static char *
reverse_name (const char *address)
{
  guint8 b[16];
  if (inet_pton (AF_INET, address, b) == 1)
    return g_strdup_printf ("%u.%u.%u.%u.in-addr.arpa", b[3], b[2], b[1], b[0]);
  if (inet_pton (AF_INET6, address, b) == 1) {
    GString *s = g_string_new (NULL);
    for (int i = 15; i >= 0; i--)
      g_string_append_printf (s, "%x.%x.", b[i] & 0xf, b[i] >> 4);
    g_string_append (s, "ip6.arpa");
    return g_string_free (s, FALSE);
  }
  return NULL;
}

gboolean
sbv_dns_reverse_target (const char *address, const char * const *zones,
                        char **zone_out, char **name_out)
{
  *zone_out = NULL;
  *name_out = NULL;
  if (!address || !zones) return FALSE;

  char *stripped = g_strstrip (g_strdup (address));
  char *full     = reverse_name (stripped);
  g_free (stripped);
  if (!full) return FALSE;

  gsize       n    = strlen (full);
  const char *best = NULL;
  gsize       best_len = 0;
  for (guint i = 0; zones[i]; i++) {
    gsize zl = strlen (zones[i]);
    if (zl < n && zl > best_len && full[n - zl - 1] == '.' &&
        g_ascii_strcasecmp (full + n - zl, zones[i]) == 0) {
      best = zones[i];
      best_len = zl;
    }
  }
  if (best) {
    *zone_out = g_strdup (best);
    *name_out = g_strndup (full, n - best_len - 1);
  }
  g_free (full);
  return best != NULL;
}
