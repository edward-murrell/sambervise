#include "sbv-deleted.h"

#include <string.h>

void
sbv_deleted_object_free (SbvDeletedObject *obj)
{
  if (!obj) return;
  g_free (obj->dn);
  g_free (obj->name);
  g_free (obj->sam);
  g_free (obj->last_parent);
  g_free (obj);
}

char *
sbv_deleted_clean_name (const char *name)
{
  if (!name) return g_strdup ("");
  const char *mark = strstr (name, "\nDEL:");
  return mark ? g_strndup (name, mark - name) : g_strdup (name);
}

SbvDeletedKind
sbv_deleted_kind_from_classes (const char * const *classes)
{
  gboolean user = FALSE, contact = FALSE;
  for (guint i = 0; classes && classes[i]; i++) {
    const char *c = classes[i];
    if (g_ascii_strcasecmp (c, "computer") == 0)           return SBV_DELETED_COMPUTER;
    if (g_ascii_strcasecmp (c, "group") == 0)              return SBV_DELETED_GROUP;
    if (g_ascii_strcasecmp (c, "organizationalUnit") == 0) return SBV_DELETED_OU;
    if (g_ascii_strcasecmp (c, "user") == 0)               user = TRUE;
    if (g_ascii_strcasecmp (c, "contact") == 0)            contact = TRUE;
  }
  /* A computer is also a user, so user is only decided once the whole
   * list has been seen. */
  if (user)    return SBV_DELETED_USER;
  if (contact) return SBV_DELETED_CONTACT;
  return SBV_DELETED_OTHER;
}

const char *
sbv_deleted_kind_label (SbvDeletedKind kind)
{
  switch (kind) {
    case SBV_DELETED_USER:     return "User";
    case SBV_DELETED_COMPUTER: return "Computer";
    case SBV_DELETED_GROUP:    return "Group";
    case SBV_DELETED_CONTACT:  return "Contact";
    case SBV_DELETED_OU:       return "OU";
    case SBV_DELETED_OTHER:
    default:                   return "Object";
  }
}

const char *
sbv_deleted_rdn_type (SbvDeletedKind kind)
{
  return kind == SBV_DELETED_OU ? "OU" : "CN";
}

gint
sbv_deleted_compare (gconstpointer a, gconstpointer b)
{
  const SbvDeletedObject *oa = *(SbvDeletedObject * const *) a;
  const SbvDeletedObject *ob = *(SbvDeletedObject * const *) b;
  if (oa->deleted != ob->deleted) return oa->deleted > ob->deleted ? -1 : 1;
  return g_utf8_collate (oa->name, ob->name);
}
