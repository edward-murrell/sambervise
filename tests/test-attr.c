#include "model/sbv-attr-format.h"

#include <glib.h>

/* SIDs decode by name even when their bytes are valid UTF-8. */
static void
test_sid (void)
{
  /* S-1-5-21-1-2-3-512: every byte is below 0x80. */
  const guint8 sid[] = { 1, 5, 0, 0, 0, 0, 0, 5,
                         21, 0, 0, 0,  1, 0, 0, 0,  2, 0, 0, 0,
                         3, 0, 0, 0,  0, 2, 0, 0 };
  char *t = sbv_attr_value_text ("objectSid", sid, sizeof sid);
  g_assert_cmpstr (t, ==, "S-1-5-21-1-2-3-512");
  g_free (t);

  /* Case doesn't matter. */
  t = sbv_attr_value_text ("OBJECTSID", sid, sizeof sid);
  g_assert_cmpstr (t, ==, "S-1-5-21-1-2-3-512");
  g_free (t);

  /* A large sub-authority stays unsigned. */
  const guint8 big[] = { 1, 1, 0, 0, 0, 0, 0, 5, 0xff, 0xff, 0xff, 0xff };
  t = sbv_sid_to_string (big, sizeof big);
  g_assert_cmpstr (t, ==, "S-1-5-4294967295");
  g_free (t);

  /* A length that doesn't match the count isn't a SID. */
  g_assert_null (sbv_sid_to_string (sid, sizeof sid - 1));
  g_assert_null (sbv_sid_to_string (sid, 4));
}

/* Appending a RID adds one sub-authority. */
static void
test_sid_append (void)
{
  const guint8 domain[] = { 1, 4, 0, 0, 0, 0, 0, 5,
                            21, 0, 0, 0,  1, 0, 0, 0,  2, 0, 0, 0,  3, 0, 0, 0 };
  gsize   len = 0;
  guint8 *sid = sbv_sid_append_rid (domain, sizeof domain, 1128, &len);
  g_assert_cmpuint (len, ==, sizeof domain + 4);
  char *t = sbv_sid_to_string (sid, len);
  g_assert_cmpstr (t, ==, "S-1-5-21-1-2-3-1128");
  g_free (t);
  g_free (sid);

  g_assert_null (sbv_sid_append_rid (domain, sizeof domain - 1, 1, &len));
}

/* GUID attributes decode when 16 bytes long. */
static void
test_guid (void)
{
  const guint8 g[16] = { 0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66,
                         0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
  char *t = sbv_attr_value_text ("objectGUID", g, 16);
  g_assert_cmpstr (t, ==, "00112233-4455-6677-8899-aabbccddeeff");
  g_free (t);

  t = sbv_attr_value_text ("invocationId", g, 16);
  g_assert_cmpstr (t, ==, "00112233-4455-6677-8899-aabbccddeeff");
  g_free (t);

  /* The wrong length falls back to the generic form. */
  t = sbv_attr_value_text ("objectGUID", g, 15);
  g_assert_cmpstr (t, ==, "<binary 15 bytes>");
  g_free (t);

  g_assert_true  (sbv_attr_is_binary ("objectGUID"));
  g_assert_true  (sbv_attr_is_binary ("schemaIDGUID"));
  g_assert_true  (sbv_attr_is_binary ("objectSid"));
  g_assert_false (sbv_attr_is_binary ("cn"));
  g_assert_false (sbv_attr_is_binary ("pwdLastSet"));
}

/* Text passes through. Other bytes get the generic form. */
static void
test_text (void)
{
  char *t = sbv_attr_value_text ("cn", (const guint8 *) "Alice", 5);
  g_assert_cmpstr (t, ==, "Alice");
  g_free (t);

  const guint8 junk[] = { 0xff, 0xfe, 0x00 };
  t = sbv_attr_value_text ("thumbnailPhoto", junk, sizeof junk);
  g_assert_cmpstr (t, ==, "<binary 3 bytes>");
  g_free (t);
}

/* Checks one note against the expected text, NULL included. */
static void
check_note (const char *attr, const char *value, const char *want)
{
  char *n = sbv_attr_note (attr, value);
  g_assert_cmpstr (n, ==, want);
  g_free (n);
}

/* Notes for timestamps and intervals. The test runs in UTC. */
static void
test_notes (void)
{
  check_note ("lockoutTime",    "134413532870703280", "2026-12-10 05:14:47");
  check_note ("lockoutTime",    "0",                  "not locked out");
  check_note ("pwdLastSet",     "0",                  "must change at next logon");
  check_note ("lastLogon",      "0",                  "never");
  check_note ("accountExpires", "9223372036854775807", "never");

  check_note ("maxPwdAge",        "-36288000000000",  "42 days");
  check_note ("lockoutDuration",  "-18000000000",     "30 minutes");
  check_note ("msDS-LockoutDuration", "-54000000000", "1 hour 30 minutes");
  check_note ("minPwdAge",        "0",                "none");
  check_note ("maxPwdAge",        "-9223372036854775808", "never");

  check_note ("whenCreated",      "20261210051447.0Z", "2026-12-10 05:14:47");
  check_note ("dSCorePropagationData", "16010101000000.0Z", "never");

  check_note ("cn",          "12345",    NULL);
  check_note ("pwdLastSet",  "notanum",  NULL);
  check_note ("whenCreated", "garbage",  NULL);
}

/* Display joins add notes and use a dash when empty. */
static void
test_join (void)
{
  char *vals[] = { (char *) "-18000000000", NULL };
  char *t = sbv_attr_join_display ("lockoutDuration", vals);
  g_assert_cmpstr (t, ==, "-18000000000 (30 minutes)");
  g_free (t);

  char *two[] = { (char *) "a", (char *) "b;c", NULL };
  t = sbv_attr_join_display ("description", two);
  g_assert_cmpstr (t, ==, "a; b;c");
  g_free (t);

  t = sbv_attr_join_display ("cn", NULL);
  g_assert_cmpstr (t, ==, "\xe2\x80\x94");
  g_free (t);
}

int
main (int argc, char *argv[])
{
  g_setenv ("TZ", "UTC", TRUE);
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/attr/sid",   test_sid);
  g_test_add_func ("/attr/sid-append", test_sid_append);
  g_test_add_func ("/attr/guid",  test_guid);
  g_test_add_func ("/attr/text",  test_text);
  g_test_add_func ("/attr/notes", test_notes);
  g_test_add_func ("/attr/join",  test_join);
  return g_test_run ();
}
