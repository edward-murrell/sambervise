#include "sbv-krb.h"
#include "sbv-dn.h"

/* Heimdal marks krb5_free_unparsed_name deprecated. MIT doesn't. */
#define KRB5_DEPRECATED_FUNCTION(x)
#include <krb5.h>
#include <string.h>

char *
sbv_krb_realm_for_base_dn (const char *base_dn)
{
  if (!base_dn || !*base_dn) return NULL;
  char *domain = sbv_dn_domain_name (base_dn);
  if (!domain || strchr (domain, '=') || !*domain) {
    g_free (domain);
    return NULL;
  }
  char *realm = g_ascii_strup (domain, -1);
  g_free (domain);
  return realm;
}

/* Returns TRUE when `server` is krbtgt/<realm>@<anything>, or any krbtgt
 * when `realm` is NULL. Compares the unparsed name, which works the same
 * with MIT and Heimdal. */
static gboolean
is_tgt_for (krb5_context ctx, krb5_const_principal server, const char *realm)
{
  char *name = NULL;
  if (krb5_unparse_name (ctx, server, &name) != 0) return FALSE;
  gboolean match = FALSE;
  if (g_str_has_prefix (name, "krbtgt/")) {
    const char *inst = name + 7;
    const char *at   = strchr (inst, '@');
    gsize       n    = at ? (gsize) (at - inst) : strlen (inst);
    match = !realm || (n == strlen (realm) && g_ascii_strncasecmp (inst, realm, n) == 0);
  }
  krb5_free_unparsed_name (ctx, name);
  return match;
}

SbvKrbState
sbv_krb_ticket_state (const char *realm, char **principal, gint64 *expires)
{
  *principal = NULL;
  *expires   = 0;

  krb5_context   ctx   = NULL;
  krb5_ccache    cc    = NULL;
  krb5_principal princ = NULL;
  krb5_cc_cursor cur   = NULL;
  SbvKrbState    state = SBV_KRB_NONE;
  gboolean       any_valid = FALSE;
  gint64         now   = g_get_real_time () / G_USEC_PER_SEC;

  if (krb5_init_context (&ctx) != 0) return SBV_KRB_NONE;
  if (krb5_cc_default (ctx, &cc) != 0 || krb5_cc_get_principal (ctx, cc, &princ) != 0)
    goto out;

  char *name = NULL;
  if (krb5_unparse_name (ctx, princ, &name) == 0) {
    *principal = g_strdup (name);
    krb5_free_unparsed_name (ctx, name);
  }

  if (krb5_cc_start_seq_get (ctx, cc, &cur) != 0) goto out;
  krb5_creds creds;
  while (krb5_cc_next_cred (ctx, cc, &cur, &creds) == 0) {
    gint64 end = creds.times.endtime;
    if (is_tgt_for (ctx, creds.server, NULL) && end > now) any_valid = TRUE;
    if (is_tgt_for (ctx, creds.server, realm)) {
      if (end > now) {
        state = SBV_KRB_OK;
        if (end > *expires) *expires = end;
      } else if (state != SBV_KRB_OK) {
        state = SBV_KRB_EXPIRED;
        *expires = end;
      }
    }
    krb5_free_cred_contents (ctx, &creds);
  }
  krb5_cc_end_seq_get (ctx, cc, &cur);
  if (state == SBV_KRB_NONE && any_valid) state = SBV_KRB_OTHER_REALM;

out:
  if (princ) krb5_free_principal (ctx, princ);
  if (cc)    krb5_cc_close (ctx, cc);
  krb5_free_context (ctx);
  return state;
}
