#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* What the default Kerberos credential cache holds for a realm. */
typedef enum {
  SBV_KRB_NONE,          /* no cache, or no ticket-granting ticket */
  SBV_KRB_EXPIRED,       /* a ticket for the realm, but it has expired */
  SBV_KRB_OTHER_REALM,   /* a valid ticket, but not for this realm */
  SBV_KRB_OK,            /* a valid ticket-granting ticket for the realm */
} SbvKrbState;

/* Checks the default credential cache for a ticket-granting ticket for
 * `realm`. A NULL `realm` accepts any realm. Sets `*principal` to the
 * cache's principal (caller frees) and `*expires` to the ticket's end as
 * Unix time, or 0. Reads a local file, so it is quick enough for the main
 * thread. */
SbvKrbState sbv_krb_ticket_state (const char  *realm,
                                  char       **principal,
                                  gint64      *expires);

/* Works out the Kerberos realm for a base DN: "DC=example,DC=com" gives
 * "EXAMPLE.COM". NULL when the DN isn't made only of DC parts. Caller
 * frees. */
char       *sbv_krb_realm_for_base_dn (const char *base_dn);

G_END_DECLS
