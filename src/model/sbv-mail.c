#include "sbv-mail.h"

#include <string.h>

gboolean
sbv_mail_address_valid (const char *address)
{
  if (!address || !*address) return FALSE;
  for (const char *p = address; *p; p++)
    if ((guchar) *p <= ' ' || *p == '<' || *p == '>' || *p == ',' || *p == ';')
      return FALSE;
  const char *at = strchr (address, '@');
  if (!at || at == address || strchr (at + 1, '@')) return FALSE;
  const char *dot = strchr (at + 1, '.');
  return dot && dot > at + 1 && dot[1] != '\0' && address[strlen (address) - 1] != '.';
}

/* Returns the length of a "<type>:" prefix at the start of `s`, counting
 * the colon, or 0 when there is none. A type is 1 to 9 letters or
 * digits, as in "smtp", "X400" or "sip". */
static gsize
prefix_len (const char *s)
{
  gsize n = 0;
  while (g_ascii_isalnum (s[n]) && n < 10) n++;
  return (n >= 1 && n <= 9 && s[n] == ':') ? n + 1 : 0;
}

char **
sbv_mail_proxy_parse (const char *text, char **error)
{
  *error = NULL;
  GPtrArray *out   = g_ptr_array_new ();
  char     **lines = g_strsplit (text ? text : "", "\n", -1);
  gboolean   have_primary = FALSE;

  for (char **l = lines; *l && !*error; l++) {
    char *line = g_strstrip (g_strdup (*l));
    if (!*line) {
      g_free (line);
      continue;
    }
    char *value = prefix_len (line) ? g_strdup (line) : g_strconcat ("smtp:", line, NULL);
    g_free (line);

    gsize       plen = prefix_len (value);
    const char *addr = value + plen;
    gboolean    smtp = g_ascii_strncasecmp (value, "smtp:", 5) == 0;
    gboolean    dup  = FALSE;
    for (guint i = 0; i < out->len && !dup; i++)
      dup = g_ascii_strcasecmp (g_ptr_array_index (out, i), value) == 0;

    if (smtp && !sbv_mail_address_valid (addr)) {
      *error = g_strdup_printf ("\"%s\" isn't a valid email address.", addr);
    } else if (!*addr) {
      *error = g_strdup_printf ("\"%s\" has no address after the prefix.", value);
    } else if (strncmp (value, "SMTP:", 5) == 0 && have_primary && !dup) {
      *error = g_strdup ("Only one address can be the primary SMTP: address. "
                         "Write the others as smtp: in lower case.");
    } else if (!dup) {
      if (strncmp (value, "SMTP:", 5) == 0) have_primary = TRUE;
      g_ptr_array_add (out, value);
      value = NULL;
    }
    g_free (value);
  }
  g_strfreev (lines);

  if (*error) {
    g_ptr_array_set_free_func (out, g_free);
    g_ptr_array_unref (out);
    return NULL;
  }
  g_ptr_array_add (out, NULL);
  return (char **) g_ptr_array_free (out, FALSE);
}

const char *
sbv_mail_proxy_primary (const char * const *proxies)
{
  for (guint i = 0; proxies && proxies[i]; i++)
    if (strncmp (proxies[i], "SMTP:", 5) == 0) return proxies[i] + 5;
  return NULL;
}
