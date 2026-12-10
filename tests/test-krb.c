#define KRB5_DEPRECATED_FUNCTION(x)
#include <krb5.h>
#include <glib.h>
#include <glib/gstdio.h>

#include "backend/sbv-krb.h"

static char *ccache_path;

/* Makes a fresh file cache for `client` holding one ticket for
 * `server` that ends `end_offset` seconds from now. */
static void
write_cache (const char *client, const char *server, gint64 end_offset)
{
  krb5_context ctx;
  krb5_ccache  cc;
  krb5_creds   creds = { 0 };
  g_assert_cmpint (krb5_init_context (&ctx), ==, 0);
  g_assert_cmpint (krb5_cc_default (ctx, &cc), ==, 0);
  g_assert_cmpint (krb5_parse_name (ctx, client, &creds.client), ==, 0);
  g_assert_cmpint (krb5_parse_name (ctx, server, &creds.server), ==, 0);
  g_assert_cmpint (krb5_cc_initialize (ctx, cc, creds.client), ==, 0);
  gint64 now = g_get_real_time () / G_USEC_PER_SEC;
  creds.times.authtime  = now - 3600;
  creds.times.starttime = now - 3600;
  creds.times.endtime   = now + end_offset;
  g_assert_cmpint (krb5_cc_store_cred (ctx, cc, &creds), ==, 0);
  krb5_free_cred_contents (ctx, &creds);
  krb5_cc_close (ctx, cc);
  krb5_free_context (ctx);
}

/* Checks the state for `realm` and frees the outputs. */
static SbvKrbState
state_for (const char *realm)
{
  char  *princ = NULL;
  gint64 end   = 0;
  SbvKrbState s = sbv_krb_ticket_state (realm, &princ, &end);
  g_free (princ);
  return s;
}

/* Each cache content gives the expected state. */
static void
test_states (void)
{
  g_unlink (ccache_path);
  g_assert_cmpint (state_for ("EXAMPLE.COM"), ==, SBV_KRB_NONE);

  write_cache ("alice@EXAMPLE.COM", "krbtgt/EXAMPLE.COM@EXAMPLE.COM", 3600);
  g_assert_cmpint (state_for ("EXAMPLE.COM"), ==, SBV_KRB_OK);
  g_assert_cmpint (state_for ("example.com"), ==, SBV_KRB_OK);
  g_assert_cmpint (state_for (NULL), ==, SBV_KRB_OK);
  g_assert_cmpint (state_for ("OTHER.TEST"), ==, SBV_KRB_OTHER_REALM);

  write_cache ("alice@EXAMPLE.COM", "krbtgt/EXAMPLE.COM@EXAMPLE.COM", -60);
  g_assert_cmpint (state_for ("EXAMPLE.COM"), ==, SBV_KRB_EXPIRED);
  g_assert_cmpint (state_for ("OTHER.TEST"), ==, SBV_KRB_NONE);

  /* A service ticket alone isn't a TGT. */
  write_cache ("alice@EXAMPLE.COM", "ldap/dc1.example.com@EXAMPLE.COM", 3600);
  g_assert_cmpint (state_for ("EXAMPLE.COM"), ==, SBV_KRB_NONE);
  g_unlink (ccache_path);
}

/* Realm from a base DN. */
static void
test_realm (void)
{
  char *r = sbv_krb_realm_for_base_dn ("DC=example,DC=com");
  g_assert_cmpstr (r, ==, "EXAMPLE.COM");
  g_free (r);
  g_assert_null (sbv_krb_realm_for_base_dn ("OU=x,DC=example,DC=com"));
  g_assert_null (sbv_krb_realm_for_base_dn (""));
  g_assert_null (sbv_krb_realm_for_base_dn (NULL));
}

int
main (int argc, char *argv[])
{
  char *dir   = g_dir_make_tmp ("sbv-krb-XXXXXX", NULL);
  ccache_path = g_build_filename (dir, "cc", NULL);
  char *env   = g_strconcat ("FILE:", ccache_path, NULL);
  g_setenv ("KRB5CCNAME", env, TRUE);
  /* An empty config, so the host's krb5.conf can't change the result. */
  char *conf  = g_build_filename (dir, "krb5.conf", NULL);
  g_file_set_contents (conf, "", 0, NULL);
  g_setenv ("KRB5_CONFIG", conf, TRUE);

  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/krb/states", test_states);
  g_test_add_func ("/krb/realm", test_realm);
  int rc = g_test_run ();

  g_unlink (ccache_path);
  g_unlink (conf);
  g_free (conf);
  g_rmdir (dir);
  g_free (env);
  g_free (ccache_path);
  g_free (dir);
  return rc;
}
