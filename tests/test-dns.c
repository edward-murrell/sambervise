#include <glib.h>
#include <string.h>
#include "model/sbv-dns-record.h"

/* Builds a record, then checks the header bytes and that it decodes. */
static void
test_a_round_trip (void)
{
  GError *err = NULL;
  GBytes *b   = sbv_dns_record_build (SBV_DNS_TYPE_A, "192.0.2.10", 900, 7, &err);
  g_assert_no_error (err);

  gsize         len = 0;
  const guint8 *d   = g_bytes_get_data (b, &len);
  g_assert_cmpuint (len, ==, 28);
  g_assert_cmpuint (d[0], ==, 4);       /* data length, LE */
  g_assert_cmpuint (d[2], ==, 1);       /* type A, LE */
  g_assert_cmpuint (d[4], ==, 5);       /* version */
  g_assert_cmpuint (d[5], ==, 0xF0);    /* rank */
  g_assert_cmpuint (d[8], ==, 7);       /* serial, LE */
  g_assert_cmpuint (d[14], ==, 0x03);   /* TTL 900 = 0x384, BE */
  g_assert_cmpuint (d[15], ==, 0x84);
  g_assert_cmpuint (d[24], ==, 192);

  SbvDnsRecord *r = sbv_dns_record_parse (d, len);
  g_assert_nonnull (r);
  g_assert_cmpuint (r->type, ==, SBV_DNS_TYPE_A);
  g_assert_cmpuint (r->ttl, ==, 900);
  g_assert_cmpuint (r->serial, ==, 7);
  g_assert_cmpstr (r->value, ==, "192.0.2.10");
  sbv_dns_record_free (r);
  g_bytes_unref (b);

  b = sbv_dns_record_build (SBV_DNS_TYPE_AAAA, "2001:db8::10", 300, 1, &err);
  g_assert_no_error (err);
  d = g_bytes_get_data (b, &len);
  r = sbv_dns_record_parse (d, len);
  g_assert_cmpstr (r->value, ==, "2001:db8::10");
  sbv_dns_record_free (r);
  g_bytes_unref (b);

  g_assert_null (sbv_dns_record_build (SBV_DNS_TYPE_A, "300.1.1.1", 900, 1, &err));
  g_assert_nonnull (err);
  g_clear_error (&err);
}

/* Names use the count-name layout: total length, label count, labels
 * and a zero byte. A trailing dot is dropped. */
static void
test_name_round_trip (void)
{
  GError *err = NULL;
  GBytes *b   = sbv_dns_record_build (SBV_DNS_TYPE_CNAME, "www.example.com.",
                                      900, 1, &err);
  g_assert_no_error (err);

  gsize         len = 0;
  const guint8 *d   = g_bytes_get_data (b, &len);
  const guint8  want[] = { 17, 3, 3, 'w','w','w', 7, 'e','x','a','m','p','l','e',
                           3, 'c','o','m', 0 };
  g_assert_cmpuint (len, ==, 24 + sizeof want);
  g_assert_cmpmem (d + 24, sizeof want, want, sizeof want);

  SbvDnsRecord *r = sbv_dns_record_parse (d, len);
  g_assert_cmpstr (r->value, ==, "www.example.com");
  sbv_dns_record_free (r);
  g_bytes_unref (b);

  g_assert_null (sbv_dns_record_build (SBV_DNS_TYPE_PTR, "bad..name", 900, 1, &err));
  g_clear_error (&err);
}

/* Appends a count name to a test buffer. */
static void
push_name (GByteArray *a, const char *const *labels)
{
  guint8 count = 0, total = 1;
  for (const char *const *l = labels; *l; l++) { count++; total += 1 + strlen (*l); }
  g_byte_array_append (a, &total, 1);
  g_byte_array_append (a, &count, 1);
  for (const char *const *l = labels; *l; l++) {
    guint8 n = strlen (*l);
    g_byte_array_append (a, &n, 1);
    g_byte_array_append (a, (const guint8 *) *l, n);
  }
  guint8 z = 0;
  g_byte_array_append (a, &z, 1);
}

/* Builds an SOA record by hand: serial 0x78a42b35, big-endian timers. */
static GBytes *
make_soa (void)
{
  GByteArray *a = g_byte_array_new ();
  guint8 hdr[24] = { 0, 0, 6, 0, 5, 0xF0, 0, 0,  0x35, 0x2b, 0xa4, 0x78,
                     0, 0, 0x0e, 0x10,  0, 0, 0, 0,  0, 0, 0, 0 };
  g_byte_array_append (a, hdr, 24);
  guint8 timers[20] = { 0x78, 0xa4, 0x2b, 0x35,  0, 0, 0x03, 0x84,
                        0, 0, 0x02, 0x58,  0, 0x01, 0x51, 0x80,
                        0, 0, 0x0e, 0x10 };
  g_byte_array_append (a, timers, 20);
  const char *mname[] = { "dc1", "example", "com", NULL };
  const char *rname[] = { "hostmaster", "example", "com", NULL };
  push_name (a, mname);
  push_name (a, rname);
  guint16 dl = a->len - 24;
  a->data[0] = dl & 0xff;
  a->data[1] = dl >> 8;
  return g_byte_array_free_to_bytes (a);
}

/* Reads the SOA serial, and bumps it in both places. */
static void
test_soa (void)
{
  GBytes  *soa    = make_soa ();
  guint32  serial = 0;
  g_assert_true (sbv_dns_soa_serial (soa, &serial));
  g_assert_cmpuint (serial, ==, 0x78a42b35);

  gsize         len  = 0;
  const guint8 *data = g_bytes_get_data (soa, &len);
  SbvDnsRecord *r    = sbv_dns_record_parse (data, len);
  g_assert_nonnull (r);
  g_assert_cmpuint (r->ttl, ==, 3600);
  g_assert_true (g_str_has_prefix (r->value, "dc1.example.com hostmaster.example.com serial 2024024885"));
  sbv_dns_record_free (r);

  GBytes *bumped = sbv_dns_soa_with_serial (soa, serial + 1);
  guint32 again  = 0;
  g_assert_true (sbv_dns_soa_serial (bumped, &again));
  g_assert_cmpuint (again, ==, serial + 1);
  const guint8 *d = g_bytes_get_data (bumped, &len);
  g_assert_cmpuint (d[8], ==, 0x36);     /* header serial, LE */
  g_bytes_unref (bumped);
  g_bytes_unref (soa);
}

/* Record names: labels of 1 to 63 bytes, "@" only when allowed. */
static void
test_names (void)
{
  g_assert_true  (sbv_dns_name_valid ("host", FALSE));
  g_assert_true  (sbv_dns_name_valid ("a.b.c.", FALSE));
  g_assert_true  (sbv_dns_name_valid ("_ldap._tcp", FALSE));
  g_assert_true  (sbv_dns_name_valid ("@", TRUE));
  g_assert_false (sbv_dns_name_valid ("@", FALSE));
  g_assert_false (sbv_dns_name_valid ("", FALSE));
  g_assert_false (sbv_dns_name_valid ("a..b", FALSE));
  g_assert_false (sbv_dns_name_valid ("has space", FALSE));
  char *long_label = g_strnfill (64, 'x');
  g_assert_false (sbv_dns_name_valid (long_label, FALSE));
  g_free (long_label);
}

/* Hints keep the zone's network, and fall back to private ranges. */
static void
test_value_hint (void)
{
  char *h;
  h = sbv_dns_value_hint (SBV_DNS_TYPE_A, "10.20.30.40");
  g_assert_cmpstr (h, ==, "10.20.30.x");
  g_free (h);
  h = sbv_dns_value_hint (SBV_DNS_TYPE_A, NULL);
  g_assert_cmpstr (h, ==, "192.168.1.10");
  g_free (h);
  h = sbv_dns_value_hint (SBV_DNS_TYPE_AAAA, "fd12:3456:789a:1::5");
  g_assert_cmpstr (h, ==, "fd12:3456:789a:1::x");
  g_free (h);
  h = sbv_dns_value_hint (SBV_DNS_TYPE_AAAA, "junk");
  g_assert_cmpstr (h, ==, "fd00::10");
  g_free (h);
  h = sbv_dns_value_hint (SBV_DNS_TYPE_CNAME, NULL);
  g_assert_cmpstr (h, ==, "host.example.com");
  g_free (h);
}

/* Short or truncated values don't decode. */
static void
test_malformed (void)
{
  guint8 shortbuf[10] = { 0 };
  g_assert_null (sbv_dns_record_parse (shortbuf, sizeof shortbuf));
  guint8 trunc[24] = { 8, 0, 1, 0 };   /* claims 8 data bytes, has none */
  g_assert_null (sbv_dns_record_parse (trunc, sizeof trunc));
}

/* Builds `value` as `type`, then decodes it and returns the text the
 * list would show. NULL when the build fails. Caller frees. */
static char *
round_trip (guint16 type, const char *value)
{
  GError *err = NULL;
  GBytes *b   = sbv_dns_record_build (type, value, 900, 1, &err);
  if (!b) {
    g_clear_error (&err);
    return NULL;
  }
  gsize         len = 0;
  const guint8 *d   = g_bytes_get_data (b, &len);
  SbvDnsRecord *r   = sbv_dns_record_parse (d, len);
  char         *out = r ? g_strdup (r->value) : NULL;
  sbv_dns_record_free (r);
  g_bytes_unref (b);
  return out;
}

/* MX, SRV and NS take the same text the list shows, and bad input
 * fails. */
static void
test_mx_srv_ns (void)
{
  char *v;
  v = round_trip (SBV_DNS_TYPE_MX, "10 mail.example.com.");
  g_assert_cmpstr (v, ==, "10 mail.example.com");
  g_free (v);
  v = round_trip (SBV_DNS_TYPE_SRV, " 0 100 389  dc1.example.com ");
  g_assert_cmpstr (v, ==, "0 100 389 dc1.example.com");
  g_free (v);
  v = round_trip (SBV_DNS_TYPE_NS, "ns1.example.com");
  g_assert_cmpstr (v, ==, "ns1.example.com");
  g_free (v);

  /* MX data: preference big-endian, then the count name. */
  GBytes       *b   = sbv_dns_record_build (SBV_DNS_TYPE_MX, "258 m.x", 900, 1, NULL);
  gsize         len = 0;
  const guint8 *d   = g_bytes_get_data (b, &len);
  g_assert_cmpuint (d[2], ==, 15);
  g_assert_cmpuint (d[24], ==, 1);
  g_assert_cmpuint (d[25], ==, 2);
  g_bytes_unref (b);

  g_assert_null (round_trip (SBV_DNS_TYPE_MX, "mail.example.com"));
  g_assert_null (round_trip (SBV_DNS_TYPE_MX, "70000 mail.example.com"));
  g_assert_null (round_trip (SBV_DNS_TYPE_MX, "-1 mail.example.com"));
  g_assert_null (round_trip (SBV_DNS_TYPE_SRV, "0 100 dc1.example.com"));
  g_assert_null (round_trip (SBV_DNS_TYPE_SRV, "0 100 389"));
  g_assert_null (round_trip (SBV_DNS_TYPE_NS, "bad name"));
}

/* TXT: plain text becomes one string, quoted text keeps its strings and
 * escapes, and what the list shows builds the same record again. */
static void
test_txt (void)
{
  char *v;
  v = round_trip (SBV_DNS_TYPE_TXT, "v=spf1 mx -all");
  g_assert_cmpstr (v, ==, "\"v=spf1 mx -all\"");
  char *again = round_trip (SBV_DNS_TYPE_TXT, v);
  g_assert_cmpstr (again, ==, v);
  g_free (again);
  g_free (v);

  v = round_trip (SBV_DNS_TYPE_TXT, "\"one\" \"two \\\"q\\\" \\\\\"");
  g_assert_cmpstr (v, ==, "\"one\" \"two \\\"q\\\" \\\\\"");
  g_free (v);

  /* 300 plain bytes split into 255 and 45. */
  char *big = g_strnfill (300, 'k');
  GBytes       *b   = sbv_dns_record_build (SBV_DNS_TYPE_TXT, big, 900, 1, NULL);
  gsize         len = 0;
  const guint8 *d   = g_bytes_get_data (b, &len);
  g_assert_cmpuint (len, ==, 24 + 1 + 255 + 1 + 45);
  g_assert_cmpuint (d[24], ==, 255);
  g_assert_cmpuint (d[24 + 256], ==, 45);
  g_bytes_unref (b);
  g_free (big);

  g_assert_null (round_trip (SBV_DNS_TYPE_TXT, ""));
  g_assert_null (round_trip (SBV_DNS_TYPE_TXT, "\"open"));
  g_assert_null (round_trip (SBV_DNS_TYPE_TXT, "\"a\"\"b\""));
  g_assert_null (round_trip (SBV_DNS_TYPE_TXT, "\"a\" b"));
}

/* Zone names: lower case, no trailing dot, and networks become reverse
 * zones. */
static void
test_zone_names (void)
{
  struct { const char *in, *out; } ok[] = {
    { "Example.ORG.",       "example.org" },
    { " lab.test ",         "lab.test" },
    { "192.168.9.0/24",     "9.168.192.in-addr.arpa" },
    { "10.0.0.0/8",         "10.in-addr.arpa" },
    { "172.16.0.0/16",      "16.172.in-addr.arpa" },
    { "2001:db8::/32",      "8.b.d.0.1.0.0.2.ip6.arpa" },
    { "fd12:3456:789a::/48","a.9.8.7.6.5.4.3.2.1.d.f.ip6.arpa" },
  };
  for (guint i = 0; i < G_N_ELEMENTS (ok); i++) {
    char *err = NULL;
    char *n   = sbv_dns_zone_name_normalise (ok[i].in, &err);
    g_assert_null (err);
    g_assert_cmpstr (n, ==, ok[i].out);
    g_free (n);
  }
  const char *bad[] = { "", ".", "a..b", "192.168.9.1/24", "192.168.0.0/20",
                        "10.0.0.0/32", "2001:db8::/33", "has space" };
  for (guint i = 0; i < G_N_ELEMENTS (bad); i++) {
    char *err = NULL;
    g_assert_null (sbv_dns_zone_name_normalise (bad[i], &err));
    g_assert_nonnull (err);
    g_free (err);
  }
}

/* A built SOA decodes and its serial can be read back. */
static void
test_soa_build (void)
{
  GBytes *soa = sbv_dns_soa_build ("dc1.example.com", "hostmaster.example.com",
                                   1, 900, 600, 86400, 3600, 3600);
  guint32 serial = 0;
  g_assert_true (sbv_dns_soa_serial (soa, &serial));
  g_assert_cmpuint (serial, ==, 1);
  gsize         len = 0;
  const guint8 *d   = g_bytes_get_data (soa, &len);
  SbvDnsRecord *r   = sbv_dns_record_parse (d, len);
  g_assert_cmpstr (r->value, ==, "dc1.example.com hostmaster.example.com serial 1 "
                                 "refresh 900 retry 600 expire 86400 minimum 3600");
  g_assert_cmpuint (r->rank, ==, SBV_DNS_RANK_ZONE);
  sbv_dns_record_free (r);
  g_bytes_unref (soa);
}

/* Checks one reverse target lookup. NULL `want_zone` expects none. */
static void
check_reverse (const char *addr, const char * const *zones,
               const char *want_zone, const char *want_name)
{
  char *zone = NULL, *name = NULL;
  gboolean ok = sbv_dns_reverse_target (addr, zones, &zone, &name);
  g_assert_cmpint (ok, ==, want_zone != NULL);
  g_assert_cmpstr (zone, ==, want_zone);
  g_assert_cmpstr (name, ==, want_name);
  g_free (zone);
  g_free (name);
}

/* PTR placement: the longest covering zone wins. */
static void
test_reverse_target (void)
{
  const char *zones[] = { "example.com", "168.192.in-addr.arpa",
                          "9.168.192.in-addr.arpa", "10.in-addr.arpa",
                          "8.b.d.0.1.0.0.2.ip6.arpa", NULL };
  check_reverse ("192.168.9.10", zones, "9.168.192.in-addr.arpa", "10");
  check_reverse ("192.168.7.5",  zones, "168.192.in-addr.arpa",   "5.7");
  check_reverse (" 10.1.2.3 ",   zones, "10.in-addr.arpa",        "3.2.1");
  check_reverse ("172.16.0.1",   zones, NULL, NULL);
  check_reverse ("2001:db8::1",  zones, "8.b.d.0.1.0.0.2.ip6.arpa",
                 "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0");
  check_reverse ("not-an-ip",    zones, NULL, NULL);
}

/* SOA edit keeps the header extras and changes the data and TTL. */
static void
test_soa_replace (void)
{
  GBytes *old = sbv_dns_soa_build ("dc1.example.com", "hostmaster.example.com",
                                   7, 900, 600, 86400, 3600, 3600);
  /* Mark the header so we can see it carried over. */
  gsize   len = 0;
  guint8 *raw = g_bytes_unref_to_data (old, &len);
  raw[6] = 0x12;
  raw[20] = 0x34;
  old = g_bytes_new_take (raw, len);

  SbvDnsSoa soa;
  g_assert_true (sbv_dns_soa_parse (old, &soa));
  g_assert_cmpstr (soa.mname, ==, "dc1.example.com");
  g_assert_cmpstr (soa.rname, ==, "hostmaster.example.com");
  g_assert_cmpuint (soa.serial, ==, 7);
  g_assert_cmpuint (soa.expire, ==, 86400);
  g_assert_cmpuint (soa.ttl, ==, 3600);

  g_free (soa.rname);
  soa.rname   = g_strdup ("admin.example.org.");
  soa.serial  = 8;
  soa.refresh = 1200;
  soa.ttl     = 600;
  GBytes *new_soa = sbv_dns_soa_replace (old, &soa);
  g_assert_nonnull (new_soa);
  sbv_dns_soa_clear (&soa);

  const guint8 *n = g_bytes_get_data (new_soa, NULL);
  g_assert_cmpuint (n[6], ==, 0x12);
  g_assert_cmpuint (n[20], ==, 0x34);
  g_assert_true (sbv_dns_soa_parse (new_soa, &soa));
  g_assert_cmpstr (soa.rname, ==, "admin.example.org");
  g_assert_cmpuint (soa.serial, ==, 8);
  g_assert_cmpuint (soa.refresh, ==, 1200);
  g_assert_cmpuint (soa.retry, ==, 600);
  g_assert_cmpuint (soa.ttl, ==, 600);
  sbv_dns_soa_clear (&soa);

  soa.mname = g_strdup ("bad name");
  soa.rname = g_strdup ("x.example.com");
  g_assert_null (sbv_dns_soa_replace (old, &soa));
  sbv_dns_soa_clear (&soa);

  g_bytes_unref (new_soa);
  g_bytes_unref (old);
}

/* Stamping sets the serial and timestamp and leaves the data alone. */
static void
test_with_stamp (void)
{
  GError *err = NULL;
  GBytes *raw = sbv_dns_record_build (SBV_DNS_TYPE_A, "10.1.2.3", 900, 5, &err);
  g_assert_no_error (err);
  guint32 now = sbv_dns_timestamp_now ();
  /* 2026 is about 3.75 million hours after 1601. */
  g_assert_cmpuint (now, >, 3700000);
  g_assert_cmpuint (now, <, 3900000);

  GBytes *dyn = sbv_dns_record_with_stamp (raw, 6, now);
  gsize len = 0;
  const guint8 *d = g_bytes_get_data (dyn, &len);
  SbvDnsRecord *r = sbv_dns_record_parse (d, len);
  g_assert_nonnull (r);
  g_assert_cmpuint (r->timestamp, ==, now);
  g_assert_cmpuint (r->serial, ==, 6);
  g_assert_cmpstr (r->value, ==, "10.1.2.3");
  g_assert_cmpuint (r->ttl, ==, 900);
  sbv_dns_record_free (r);

  GBytes *stat = sbv_dns_record_with_stamp (dyn, 7, 0);
  d = g_bytes_get_data (stat, &len);
  r = sbv_dns_record_parse (d, len);
  g_assert_cmpuint (r->timestamp, ==, 0);
  sbv_dns_record_free (r);

  g_assert_null (sbv_dns_record_with_stamp (NULL, 1, 1));
  g_bytes_unref (stat);
  g_bytes_unref (dyn);
  g_bytes_unref (raw);
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/dns/a-round-trip",    test_a_round_trip);
  g_test_add_func ("/dns/name-round-trip", test_name_round_trip);
  g_test_add_func ("/dns/soa",             test_soa);
  g_test_add_func ("/dns/names",           test_names);
  g_test_add_func ("/dns/value-hint",      test_value_hint);
  g_test_add_func ("/dns/malformed",       test_malformed);
  g_test_add_func ("/dns/mx-srv-ns",       test_mx_srv_ns);
  g_test_add_func ("/dns/txt",             test_txt);
  g_test_add_func ("/dns/zone-names",      test_zone_names);
  g_test_add_func ("/dns/soa-build",       test_soa_build);
  g_test_add_func ("/dns/reverse-target", test_reverse_target);
  g_test_add_func ("/dns/soa-replace", test_soa_replace);
  g_test_add_func ("/dns/with-stamp", test_with_stamp);
  return g_test_run ();
}
