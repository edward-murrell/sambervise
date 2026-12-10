#include "sbv-group.h"
#include "sbv-search.h"

struct _SbvGroup {
  GObject  parent;
  char    *dn;
  char    *sam;
  char    *display_name;
  char    *description;
  char    *mail;
  char    *mail_display_name;   /* displayName */
  char   **proxy_addresses;     /* GStrv, owned */
  gint32   group_type;
  char   **members;    /* GStrv of member DNs, owned */
  /* RFC2307 / POSIX */
  gint        gid_number; /* -1 = not present */
  gint64      rid;        /* last subauthority of objectSid; -1 if absent */
  char      **member_uid; /* GStrv of Unix usernames, owned */
  /* Raw LDAP attribute dump — char* → GStrv, owned */
  GHashTable *ldap_attrs;
};

G_DEFINE_TYPE (SbvGroup, sbv_group, G_TYPE_OBJECT)

static void
sbv_group_finalize (GObject *object)
{
  SbvGroup *self = SBV_GROUP (object);
  g_free (self->dn);
  g_free (self->sam);
  g_free (self->display_name);
  g_free (self->description);
  g_free (self->mail);
  g_free (self->mail_display_name);
  g_strfreev (self->proxy_addresses);
  g_strfreev (self->members);
  g_strfreev (self->member_uid);
  g_clear_pointer (&self->ldap_attrs, g_hash_table_unref);
  G_OBJECT_CLASS (sbv_group_parent_class)->finalize (object);
}

static void sbv_group_class_init (SbvGroupClass *klass) { G_OBJECT_CLASS (klass)->finalize = sbv_group_finalize; }
static void sbv_group_init       (SbvGroup *self)        { self->gid_number = -1; self->rid = -1; }

SbvGroup *
sbv_group_new (void)
{
  return g_object_new (SBV_TYPE_GROUP, NULL);
}

const char *sbv_group_get_dn           (SbvGroup *self) { return self->dn; }
const char *sbv_group_get_sam          (SbvGroup *self) { return self->sam; }
const char *sbv_group_get_display_name (SbvGroup *self) { return self->display_name; }
const char *sbv_group_get_description  (SbvGroup *self) { return self->description; }
gint32      sbv_group_get_group_type   (SbvGroup *self) { return self->group_type; }
const char *sbv_group_get_mail         (SbvGroup *self) { return self->mail; }
const char *sbv_group_get_mail_display_name (SbvGroup *self) { return self->mail_display_name; }
const char * const *sbv_group_get_proxy_addresses (SbvGroup *self) { return (const char * const *) self->proxy_addresses; }

const char * const *
sbv_group_get_members (SbvGroup *self)
{
  return (const char * const *) self->members;
}

guint
sbv_group_get_member_count (SbvGroup *self)
{
  if (!self->members)
    return 0;
  return g_strv_length (self->members);
}

void sbv_group_set_dn           (SbvGroup *self, const char *v) { g_free (self->dn);           self->dn           = g_strdup (v); }
void sbv_group_set_sam          (SbvGroup *self, const char *v) { g_free (self->sam);          self->sam          = g_strdup (v); }
void sbv_group_set_display_name (SbvGroup *self, const char *v) { g_free (self->display_name); self->display_name = g_strdup (v); }
void sbv_group_set_description  (SbvGroup *self, const char *v) { g_free (self->description);  self->description  = g_strdup (v); }
void sbv_group_set_mail         (SbvGroup *self, const char *v) { g_free (self->mail);  self->mail  = g_strdup (v); }
void sbv_group_set_mail_display_name (SbvGroup *self, const char *v) { g_free (self->mail_display_name); self->mail_display_name = g_strdup (v); }
void sbv_group_set_proxy_addresses   (SbvGroup *self, char **v) { g_strfreev (self->proxy_addresses); self->proxy_addresses = v; }
void sbv_group_set_group_type   (SbvGroup *self, gint32      v) { self->group_type = v; }

void
sbv_group_set_members (SbvGroup *self, char **members)
{
  g_strfreev (self->members);
  self->members = members;
}

gint sbv_group_get_gid_number (SbvGroup *self) { return self->gid_number; }
void sbv_group_set_gid_number (SbvGroup *self, gint gid) { self->gid_number = gid; }

gint64 sbv_group_get_rid (SbvGroup *self) { return self->rid; }
void   sbv_group_set_rid (SbvGroup *self, gint64 rid) { self->rid = rid; }

const char * const *
sbv_group_get_member_uid (SbvGroup *self)
{
  return (const char * const *) self->member_uid;
}

guint
sbv_group_get_member_uid_count (SbvGroup *self)
{
  if (!self->member_uid) return 0;
  return g_strv_length (self->member_uid);
}

void
sbv_group_set_member_uid (SbvGroup *self, char **uids)
{
  g_strfreev (self->member_uid);
  self->member_uid = uids;
}

GHashTable *sbv_group_get_ldap_attrs (SbvGroup *self) { return self->ldap_attrs; }
void
sbv_group_set_ldap_attrs (SbvGroup *self, GHashTable *attrs)
{
  g_clear_pointer (&self->ldap_attrs, g_hash_table_unref);
  self->ldap_attrs = attrs;
}

/* Maps the domain-relative RIDs that appear as primary groups to their
 * default names. */
const char *
sbv_group_well_known_name (gint64 rid)
{
  switch (rid) {
  case 512: return "Domain Admins";
  case 513: return "Domain Users";
  case 514: return "Domain Guests";
  case 515: return "Domain Computers";
  case 516: return "Domain Controllers";
  case 521: return "Read-only Domain Controllers";
  default:  return NULL;
  }
}

gint
sbv_group_compare_by_name (gconstpointer a, gconstpointer b, gpointer user_data)
{
  (void) user_data;
  SbvGroup *x = (SbvGroup *) a;
  SbvGroup *y = (SbvGroup *) b;
  const char *ta = sbv_group_get_display_name (x);
  const char *tb = sbv_group_get_display_name (y);
  if (!ta) ta = sbv_group_get_sam (x);
  if (!tb) tb = sbv_group_get_sam (y);
  gint c = sbv_name_compare (ta, tb);
  return c != 0 ? c : sbv_name_compare (sbv_group_get_sam (x), sbv_group_get_sam (y));
}
