#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Mail attributes on groups and other mail-enabled objects: `mail` holds
 * the main address and `proxyAddresses` the full list, each as
 * "<type>:<address>". By convention "SMTP:" in capitals marks the primary
 * SMTP address and "smtp:" marks aliases. Pure functions, no I/O. */

/* TRUE when `address` looks like an email address: one "@" with text on
 * both sides, a dot in the domain, and no spaces. */
gboolean sbv_mail_address_valid      (const char *address);

/* Turns the lines a user typed into proxyAddresses values. Blank lines
 * are dropped and spaces trimmed. A line with no "<type>:" prefix gets
 * "smtp:". Lines that differ only in case are kept once. Returns NULL
 * with `*error` set to a message for the user when an SMTP address isn't
 * valid or more than one line is a primary "SMTP:". An empty result is
 * an empty vector, not NULL. Caller frees with g_strfreev. */
char   **sbv_mail_proxy_parse        (const char  *text,
                                      char       **error);

/* Returns the address of the primary "SMTP:" entry, or NULL when there
 * isn't one. Points into `proxies`. */
const char *sbv_mail_proxy_primary   (const char * const *proxies);

G_END_DECLS
