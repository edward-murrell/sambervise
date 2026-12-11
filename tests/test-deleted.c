#include <glib.h>

#include "model/sbv-deleted.h"

/* The DEL mark and GUID come off the name. */
static void
test_clean_name (void)
{
  char *n = sbv_deleted_clean_name ("Rb Test\nDEL:64c4ccc1-f7a9-41b7-98d0-c83221b0d199");
  g_assert_cmpstr (n, ==, "Rb Test");
  g_free (n);
  n = sbv_deleted_clean_name ("Plain");
  g_assert_cmpstr (n, ==, "Plain");
  g_free (n);
  n = sbv_deleted_clean_name (NULL);
  g_assert_cmpstr (n, ==, "");
  g_free (n);
}

/* Computers are users too, so the most specific class wins. */
static void
test_kind (void)
{
  const char *user[]     = { "top", "person", "organizationalPerson", "user", NULL };
  const char *computer[] = { "top", "person", "organizationalPerson", "user", "computer", NULL };
  const char *ou[]       = { "top", "organizationalUnit", NULL };
  const char *contact[]  = { "top", "person", "organizationalPerson", "contact", NULL };
  const char *other[]    = { "top", "container", NULL };
  g_assert_cmpint (sbv_deleted_kind_from_classes (user), ==, SBV_DELETED_USER);
  g_assert_cmpint (sbv_deleted_kind_from_classes (computer), ==, SBV_DELETED_COMPUTER);
  g_assert_cmpint (sbv_deleted_kind_from_classes (ou), ==, SBV_DELETED_OU);
  g_assert_cmpint (sbv_deleted_kind_from_classes (contact), ==, SBV_DELETED_CONTACT);
  g_assert_cmpint (sbv_deleted_kind_from_classes (other), ==, SBV_DELETED_OTHER);
  g_assert_cmpstr (sbv_deleted_rdn_type (SBV_DELETED_OU), ==, "OU");
  g_assert_cmpstr (sbv_deleted_rdn_type (SBV_DELETED_USER), ==, "CN");
}

/* Newest first, then by name. */
static void
test_sort (void)
{
  SbvDeletedObject a = { .name = (char *) "b", .deleted = 100 };
  SbvDeletedObject b = { .name = (char *) "a", .deleted = 100 };
  SbvDeletedObject c = { .name = (char *) "z", .deleted = 200 };
  GPtrArray *arr = g_ptr_array_new ();
  g_ptr_array_add (arr, &a);
  g_ptr_array_add (arr, &b);
  g_ptr_array_add (arr, &c);
  g_ptr_array_sort (arr, sbv_deleted_compare);
  g_assert_true (arr->pdata[0] == &c);
  g_assert_true (arr->pdata[1] == &b);
  g_assert_true (arr->pdata[2] == &a);
  g_ptr_array_free (arr, TRUE);
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/deleted/clean-name", test_clean_name);
  g_test_add_func ("/deleted/kind", test_kind);
  g_test_add_func ("/deleted/sort", test_sort);
  return g_test_run ();
}
