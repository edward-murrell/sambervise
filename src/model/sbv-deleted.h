#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Deleted objects from the domain's Deleted Objects container. Plain
 * structs and pure helpers, no I/O. */

typedef enum {
  SBV_DELETED_OTHER,
  SBV_DELETED_USER,
  SBV_DELETED_COMPUTER,
  SBV_DELETED_GROUP,
  SBV_DELETED_CONTACT,
  SBV_DELETED_OU,
} SbvDeletedKind;

/* One deleted object. */
typedef struct {
  char           *dn;           /* its DN under Deleted Objects */
  char           *name;         /* the original RDN value, "\nDEL:<guid>" removed */
  char           *sam;          /* sAMAccountName, or NULL */
  char           *last_parent;  /* lastKnownParent, or NULL */
  SbvDeletedKind  kind;
  gint64          deleted;      /* whenChanged as Unix time, or 0 */
  gboolean        recycled;     /* only a few attributes are left */
  gint64          uac;          /* userAccountControl, or -1 */
} SbvDeletedObject;

void            sbv_deleted_object_free (SbvDeletedObject *obj);

/* Removes the "\nDEL:<guid>" a DC adds to a deleted object's name. Takes
 * the cn or ou value as stored. Caller frees. */
char           *sbv_deleted_clean_name  (const char *name);

/* Picks the kind from an object's objectClass values. */
SbvDeletedKind  sbv_deleted_kind_from_classes (const char * const *classes);

/* A one-word label such as "User" or "OU". Static string. */
const char     *sbv_deleted_kind_label  (SbvDeletedKind kind);

/* The RDN attribute a restored object needs: "OU" for an OU, else "CN".
 * Static string. */
const char     *sbv_deleted_rdn_type    (SbvDeletedKind kind);

/* Sorts newest deletion first, then by name. For g_ptr_array_sort. */
gint            sbv_deleted_compare     (gconstpointer a, gconstpointer b);

G_END_DECLS
