#include <glib.h>
#include <string.h>

#include "model/sbv-security.h"

/* Appends a little-endian 16-bit value. */
static void
put16 (GByteArray *b, guint16 v)
{
  guint8 x[2] = { v & 0xff, v >> 8 };
  g_byte_array_append (b, x, 2);
}

/* Appends a little-endian 32-bit value. */
static void
put32 (GByteArray *b, guint32 v)
{
  guint8 x[4] = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, v >> 24 };
  g_byte_array_append (b, x, 4);
}

/* Appends a binary SID with authority 5 and the given sub-authorities. */
static void
put_sid (GByteArray *b, guint n, const guint32 *subs)
{
  guint8 head[8] = { 1, (guint8) n, 0, 0, 0, 0, 0, 5 };
  g_byte_array_append (b, head, 8);
  for (guint i = 0; i < n; i++) put32 (b, subs[i]);
}

/* Appends the GUID 4c164200-20c0-11d0-a768-00aa006e0529 (Personal
 * Information) in AD's mixed-endian form. */
static void
put_guid_personal (GByteArray *b)
{
  static const guint8 g[16] = { 0x00, 0x42, 0x16, 0x4c, 0xc0, 0x20, 0xd0, 0x11,
                                0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29 };
  g_byte_array_append (b, g, 16);
}

/* Appends the GUID bf967aba-0de6-11d0-a285-00aa003049e2 (user class). */
static void
put_guid_user (GByteArray *b)
{
  static const guint8 g[16] = { 0xba, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11,
                                0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49, 0xe2 };
  g_byte_array_append (b, g, 16);
}

/* Builds a descriptor: owner S-1-5-18, no group, and a DACL with
 * (A;;full;;;SY), (OA;CIIOID;RP;personal;user;S-1-5-32-554) and
 * (D;;WD;;;S-1-5-11). */
static GByteArray *
build_sd (guint16 control)
{
  static const guint32 sy[]   = { 18 };
  static const guint32 ru[]   = { 32, 554 };
  static const guint32 au[]   = { 11 };

  GByteArray *acl = g_byte_array_new ();
  put16 (acl, 0);  /* rev + sbz, fixed below */
  put16 (acl, 0);  /* size, fixed below */
  put16 (acl, 3);
  put16 (acl, 0);

  /* ACE 1: allowed, full control, SYSTEM. 8 + 12 bytes. */
  guint8 h1[4] = { 0x00, 0x00, 20, 0 };
  g_byte_array_append (acl, h1, 4);
  put32 (acl, 0xF01FF);
  put_sid (acl, 1, sy);

  /* ACE 2: object allowed, both GUIDs. 8 + 4 + 32 + 16 bytes. */
  guint8 h2[4] = { 0x05, 0x02 | 0x08 | 0x10, 60, 0 };
  g_byte_array_append (acl, h2, 4);
  put32 (acl, 0x10);
  put32 (acl, 0x3);
  put_guid_personal (acl);
  put_guid_user (acl);
  put_sid (acl, 2, ru);

  /* ACE 3: denied, write DACL, Authenticated Users. */
  guint8 h3[4] = { 0x01, 0x00, 20, 0 };
  g_byte_array_append (acl, h3, 4);
  put32 (acl, 0x40000);
  put_sid (acl, 1, au);

  acl->data[0] = 4;
  acl->data[2] = acl->len & 0xff;
  acl->data[3] = acl->len >> 8;

  GByteArray *sd = g_byte_array_new ();
  guint8 head[4] = { 1, 0, 0, 0 };
  g_byte_array_append (sd, head, 4);
  sd->data[2] = control & 0xff;
  sd->data[3] = control >> 8;
  put32 (sd, 20);                 /* owner */
  put32 (sd, 0);                  /* group */
  put32 (sd, 0);                  /* SACL */
  put32 (sd, 20 + 12);            /* DACL */
  put_sid (sd, 1, sy);
  g_byte_array_append (sd, acl->data, acl->len);
  g_byte_array_unref (acl);
  return sd;
}

/* A built descriptor parses into the expected entries. */
static void
test_parse (void)
{
  GByteArray *b = build_sd (0x8000 | SBV_SD_DACL_PRESENT | SBV_SD_DACL_PROTECTED);
  GError *error = NULL;
  SbvSecDesc *sd = sbv_sd_parse (b->data, b->len, &error);
  g_assert_no_error (error);
  g_assert_nonnull (sd);
  g_assert_cmpstr (sd->owner, ==, "S-1-5-18");
  g_assert_null (sd->group);
  g_assert_true (sbv_sd_is_protected (sd));
  g_assert_cmpuint (sd->dacl->len, ==, 3);

  SbvAce *a = g_ptr_array_index (sd->dacl, 0);
  g_assert_true (sbv_ace_is_allow (a));
  g_assert_false (sbv_ace_is_inherited (a));
  g_assert_cmpstr (a->sid, ==, "S-1-5-18");
  g_assert_cmpuint (a->mask, ==, 0xF01FF);

  a = g_ptr_array_index (sd->dacl, 1);
  g_assert_true (sbv_ace_is_allow (a));
  g_assert_true (sbv_ace_is_inherited (a));
  g_assert_cmpstr (a->object_type, ==, "4c164200-20c0-11d0-a768-00aa006e0529");
  g_assert_cmpstr (a->inherited_type, ==, "bf967aba-0de6-11d0-a285-00aa003049e2");
  g_assert_cmpstr (a->sid, ==, "S-1-5-32-554");

  a = g_ptr_array_index (sd->dacl, 2);
  g_assert_true (sbv_ace_is_deny (a));
  g_assert_cmpstr (sbv_ace_type_label (a), ==, "Deny");
  sbv_sd_free (sd);
  g_byte_array_unref (b);
}

/* Cut-off and wrong data fail without crashing. */
static void
test_parse_bad (void)
{
  GByteArray *b = build_sd (0x8000 | SBV_SD_DACL_PRESENT);
  for (guint n = 0; n < b->len; n++) {
    GError *error = NULL;
    SbvSecDesc *sd = sbv_sd_parse (b->data, n, &error);
    g_assert_null (sd);
    g_assert_nonnull (error);
    g_error_free (error);
  }
  guint8 junk[24] = { 2 };
  g_assert_null (sbv_sd_parse (junk, sizeof junk, NULL));

  /* No DACL flag means no DACL, whatever the offset says. */
  b->data[2] = 0;
  b->data[3] = 0x80;
  SbvSecDesc *sd = sbv_sd_parse (b->data, b->len, NULL);
  g_assert_nonnull (sd);
  g_assert_null (sd->dacl);
  sbv_sd_free (sd);
  g_byte_array_unref (b);
}

/* Masks become readable text. */
static void
test_rights_text (void)
{
  SbvAce a = { 0 };
  char *t;

  a.mask = 0xF01FF;
  t = sbv_ace_rights_text (&a, NULL, SBV_GUID_UNKNOWN);
  g_assert_cmpstr (t, ==, "Full control");
  g_free (t);

  a.mask = 0x20094;   /* LCRPLORC */
  t = sbv_ace_rights_text (&a, NULL, SBV_GUID_UNKNOWN);
  g_assert_cmpstr (t, ==, "Read");
  g_free (t);

  a.mask = 0xF01BD;   /* the BA entry: no DC or DT */
  t = sbv_ace_rights_text (&a, NULL, SBV_GUID_UNKNOWN);
  g_assert_cmpstr (t, ==, "Read, Write, Create all child objects, All extended rights, "
                          "Delete, Modify permissions, Modify owner");
  g_free (t);

  a.mask = 0x4;
  t = sbv_ace_rights_text (&a, NULL, SBV_GUID_UNKNOWN);
  g_assert_cmpstr (t, ==, "List contents");
  g_free (t);

  a.object_type = (char *) "00299570-246d-11d0-a768-00aa006e0529";
  a.mask = 0x100;
  t = sbv_ace_rights_text (&a, "Reset Password", SBV_GUID_EXTENDED_RIGHT);
  g_assert_cmpstr (t, ==, "Reset Password");
  g_free (t);

  a.mask = 0x30;
  t = sbv_ace_rights_text (&a, "member", SBV_GUID_ATTRIBUTE);
  g_assert_cmpstr (t, ==, "Read and write member");
  g_free (t);

  a.mask = 0x3;
  t = sbv_ace_rights_text (&a, "user", SBV_GUID_CLASS);
  g_assert_cmpstr (t, ==, "Create and delete user objects");
  g_free (t);

  a.mask = 0x8;
  t = sbv_ace_rights_text (&a, "Validated write to DNS host name", SBV_GUID_VALIDATED_WRITE);
  g_assert_cmpstr (t, ==, "Validated write to DNS host name");
  g_free (t);

  /* An unknown GUID stands in for the name. */
  a.mask = 0x10;
  t = sbv_ace_rights_text (&a, NULL, SBV_GUID_UNKNOWN);
  g_assert_cmpstr (t, ==, "Read 00299570-246d-11d0-a768-00aa006e0529");
  g_free (t);

  a.object_type = NULL;
  a.mask = 0x01000000;
  t = sbv_ace_rights_text (&a, NULL, SBV_GUID_UNKNOWN);
  g_assert_cmpstr (t, ==, "Other rights 0x1000000");
  g_free (t);
}

/* Inherit flags become a scope. */
static void
test_applies_to (void)
{
  SbvAce a = { 0 };
  char *t;

  t = sbv_ace_applies_to (&a, NULL);
  g_assert_cmpstr (t, ==, "This object only");
  g_free (t);

  a.flags = SBV_ACE_CONTAINER_INHERIT;
  t = sbv_ace_applies_to (&a, NULL);
  g_assert_cmpstr (t, ==, "This object and all descendants");
  g_free (t);

  a.flags = SBV_ACE_CONTAINER_INHERIT | SBV_ACE_INHERIT_ONLY | SBV_ACE_INHERITED;
  t = sbv_ace_applies_to (&a, NULL);
  g_assert_cmpstr (t, ==, "All descendant objects");
  g_free (t);

  t = sbv_ace_applies_to (&a, "user");
  g_assert_cmpstr (t, ==, "Descendant user objects");
  g_free (t);

  a.flags = SBV_ACE_CONTAINER_INHERIT | SBV_ACE_NO_PROPAGATE;
  t = sbv_ace_applies_to (&a, NULL);
  g_assert_cmpstr (t, ==, "This object and child objects");
  g_free (t);
}

/* SIDs with no directory object get names. Others don't. */
static void
test_wellknown (void)
{
  g_assert_cmpstr (sbv_sid_wellknown_name ("S-1-1-0"), ==, "Everyone");
  g_assert_cmpstr (sbv_sid_wellknown_name ("S-1-5-10"), ==, "Self");
  g_assert_cmpstr (sbv_sid_wellknown_name ("S-1-5-11"), ==, "Authenticated Users");
  g_assert_null (sbv_sid_wellknown_name ("S-1-5-21-1-2-3-512"));
  g_assert_null (sbv_sid_wellknown_name (NULL));
}

/* Registers the tests. */
int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/security/parse", test_parse);
  g_test_add_func ("/security/parse-bad", test_parse_bad);
  g_test_add_func ("/security/rights-text", test_rights_text);
  g_test_add_func ("/security/applies-to", test_applies_to);
  g_test_add_func ("/security/wellknown", test_wellknown);
  return g_test_run ();
}
