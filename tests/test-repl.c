#include <glib.h>
#include <string.h>
#include "model/sbv-repl.h"

/* Writes a little-endian 32-bit value. */
static void
put32 (guint8 *p, guint32 v)
{
  p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

/* Writes a little-endian 64-bit value. */
static void
put64 (guint8 *p, guint64 v)
{
  put32 (p, (guint32) v);
  put32 (p + 4, (guint32) (v >> 32));
}

/* Builds a version 1 blob shaped like the one Samba wrote on the demo
 * DC: one failure, error 1311, and the partner's DNS name in other_info. */
static guint8 *
sample_blob (gsize *len)
{
  const char *name = "f1e72d02-7837-4c9d-86ea-8356971ae2c6._msdcs.example.com";
  gsize       nl   = strlen (name) + 1;
  *len = 208 + 4 + nl;
  guint8 *b = g_malloc0 (*len);
  put32 (b, 1);
  put32 (b + 8, (guint32) *len);
  put32 (b + 12, 1);
  put64 (b + 16, G_GUINT64_CONSTANT (13441344676));
  put64 (b + 24, G_GUINT64_CONSTANT (13441344678));
  put32 (b + 32, 1311);
  put32 (b + 36, 208);
  put32 (b + 40, (guint32) (4 + nl));
  put32 (b + 44, 0x70);
  const guint8 guid[16] = { 0x02, 0x2d, 0xe7, 0xf1, 0x37, 0x78, 0x9d, 0x4c,
                            0x86, 0xea, 0x83, 0x56, 0x97, 0x1a, 0xe2, 0xc6 };
  memcpy (b + 160, guid, 16);
  put32 (b + 208, (guint32) nl);
  memcpy (b + 212, name, nl);
  return b;
}

/* The fields Samba's ndrdump showed for the demo DC's repsFrom. */
static void
test_parse (void)
{
  gsize        len = 0;
  guint8      *b   = sample_blob (&len);
  SbvReplLink *l   = sbv_repl_link_parse (b, len, TRUE);
  g_assert_nonnull (l);
  g_assert_true (l->inbound);
  g_assert_cmpuint (l->failures, ==, 1);
  g_assert_cmpuint (l->result, ==, 1311);
  g_assert_cmpuint (l->flags, ==, 0x70);
  g_assert_cmpint (l->last_success, ==, G_GINT64_CONSTANT (13441344676) - G_GINT64_CONSTANT (11644473600));
  g_assert_cmpstr (l->partner_guid, ==, "f1e72d02-7837-4c9d-86ea-8356971ae2c6");
  g_assert_cmpstr (l->partner_dns, ==, "f1e72d02-7837-4c9d-86ea-8356971ae2c6._msdcs.example.com");
  g_assert_true (sbv_repl_link_failing (l));
  g_assert_nonnull (sbv_repl_error_text (1311));
  sbv_repl_link_free (l);

  /* A bad other_info offset loses only the name. */
  put32 (b + 36, 4000);
  l = sbv_repl_link_parse (b, len, FALSE);
  g_assert_nonnull (l);
  g_assert_null (l->partner_dns);
  g_assert_false (l->inbound);
  sbv_repl_link_free (l);

  /* Never tried: zero times stay zero. */
  put64 (b + 16, 0);
  put64 (b + 24, 0);
  put32 (b + 32, 0);
  l = sbv_repl_link_parse (b, len, TRUE);
  g_assert_cmpint (l->last_success, ==, 0);
  g_assert_cmpint (l->last_attempt, ==, 0);
  g_assert_false (sbv_repl_link_failing (l));
  sbv_repl_link_free (l);

  /* Short blobs and unknown versions don't decode. */
  g_assert_null (sbv_repl_link_parse (b, 100, TRUE));
  put32 (b, 3);
  g_assert_null (sbv_repl_link_parse (b, len, TRUE));
  g_free (b);
}

/* Ages round down to whole units. */
static void
test_age (void)
{
  struct { gint64 d; const char *want; } cases[] = {
    { -30, "just now" }, { 59, "just now" }, { 60, "1 minute ago" },
    { 3599, "59 minutes ago" }, { 3600, "1 hour ago" }, { 7300, "2 hours ago" },
    { 86400, "1 day ago" }, { 86400 * 9, "9 days ago" },
  };
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++) {
    char *t = sbv_repl_age_text (1000000 - cases[i].d, 1000000);
    g_assert_cmpstr (t, ==, cases[i].want);
    g_free (t);
  }
}

/* Partition labels. */
static void
test_nc_label (void)
{
  struct { const char *nc, *want; } cases[] = {
    { "DC=example,DC=com",                            "example.com" },
    { "CN=Configuration,DC=example,DC=com",           "Configuration" },
    { "CN=Schema,CN=Configuration,DC=example,DC=com", "Schema" },
    { "DC=DomainDnsZones,DC=example,DC=com",          "Domain DNS zones" },
    { "DC=ForestDnsZones,DC=example,DC=com",          "Forest DNS zones" },
    { "OU=Odd,DC=example,DC=com",                     "OU=Odd,DC=example,DC=com" },
  };
  for (guint i = 0; i < G_N_ELEMENTS (cases); i++) {
    char *t = sbv_repl_nc_label (cases[i].nc);
    g_assert_cmpstr (t, ==, cases[i].want);
    g_free (t);
  }
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/repl/parse",    test_parse);
  g_test_add_func ("/repl/age",      test_age);
  g_test_add_func ("/repl/nc-label", test_nc_label);
  return g_test_run ();
}
