#include <glib.h>
#include <glib/gstdio.h>

#include "backend/sbv-queries.h"

/* Upsert keeps names unique and sorted, and remove drops one. */
static void
test_edit (void)
{
  GPtrArray *q = sbv_queries_load (NULL);
  g_assert_cmpuint (q->len, ==, 0);
  sbv_queries_upsert (q, "locked", "(lockoutTime>=1)");
  sbv_queries_upsert (q, "Admins", "(adminCount=1)");
  sbv_queries_upsert (q, "locked", "(lockoutTime>=2)");
  g_assert_cmpuint (q->len, ==, 2);
  g_assert_cmpstr (((SbvQuery *) q->pdata[0])->name, ==, "Admins");
  g_assert_cmpstr (((SbvQuery *) q->pdata[1])->filter, ==, "(lockoutTime>=2)");
  g_assert_true  (sbv_queries_remove (q, "Admins"));
  g_assert_false (sbv_queries_remove (q, "Admins"));
  g_assert_cmpuint (q->len, ==, 1);
  g_ptr_array_unref (q);
}

/* Save then load gives the same list, names with brackets included. */
static void
test_round_trip (void)
{
  char *dir  = g_dir_make_tmp ("sbv-queries-XXXXXX", NULL);
  char *path = g_build_filename (dir, "sub", "queries.ini", NULL);

  GPtrArray *q = sbv_queries_load (path);
  sbv_queries_upsert (q, "[odd] name = yes", "(&(objectClass=user)(cn=a\\2a))");
  sbv_queries_upsert (q, "b", "(cn=b)");
  GError *err = NULL;
  g_assert_true (sbv_queries_save (path, q, &err));
  g_assert_no_error (err);
  g_ptr_array_unref (q);

  q = sbv_queries_load (path);
  g_assert_cmpuint (q->len, ==, 2);
  g_assert_cmpstr (((SbvQuery *) q->pdata[0])->name, ==, "[odd] name = yes");
  g_assert_cmpstr (((SbvQuery *) q->pdata[0])->filter, ==, "(&(objectClass=user)(cn=a\\2a))");
  g_ptr_array_unref (q);

  g_unlink (path);
  char *sub = g_path_get_dirname (path);
  g_rmdir (sub);
  g_rmdir (dir);
  g_free (sub);
  g_free (path);
  g_free (dir);
}

int
main (int argc, char *argv[])
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/queries/edit", test_edit);
  g_test_add_func ("/queries/round-trip", test_round_trip);
  return g_test_run ();
}
