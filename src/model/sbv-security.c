#include "sbv-security.h"
#include "sbv-attr-format.h"
#include "sbv-repl.h"
#include "../sbv-error.h"

#include <gio/gio.h>
#include <string.h>

#define SD_HEADER_LEN  20
#define ACL_HEADER_LEN 8
#define ACE_HEADER_LEN 4

#define OBJECT_TYPE_PRESENT     0x1
#define INHERITED_TYPE_PRESENT  0x2

/* Reads a little-endian 16-bit value. */
static guint16
le16 (const guint8 *p)
{
  return (guint16) (p[0] | (p[1] << 8));
}

/* Reads a little-endian 32-bit value. */
static guint32
le32 (const guint8 *p)
{
  return p[0] | (p[1] << 8) | (p[2] << 16) | ((guint32) p[3] << 24);
}

/* Reads the SID at `off`, which may run to `end`. Returns NULL when it
 * doesn't fit. Sets `used` to its length. Caller frees. */
static char *
read_sid (const guint8 *d, gsize off, gsize end, gsize *used)
{
  if (off + 8 > end) return NULL;
  gsize n = 8 + 4 * (gsize) d[off + 1];
  if (off + n > end) return NULL;
  if (used) *used = n;
  return sbv_sid_to_string (d + off, n);
}

void
sbv_ace_free (SbvAce *ace)
{
  if (!ace) return;
  g_free (ace->sid);
  g_free (ace->object_type);
  g_free (ace->inherited_type);
  g_free (ace);
}

void
sbv_sd_free (SbvSecDesc *sd)
{
  if (!sd) return;
  g_free (sd->owner);
  g_free (sd->group);
  g_clear_pointer (&sd->dacl, g_ptr_array_unref);
  g_free (sd);
}

/* TRUE for the ACE types that carry object and inherited object GUIDs. */
static gboolean
is_object_type (guint8 type)
{
  return type == SBV_ACE_ALLOWED_OBJECT || type == SBV_ACE_DENIED_OBJECT ||
         type == SBV_ACE_AUDIT_OBJECT   || type == 0x08 ||
         (type >= 0x0B && type <= 0x10);
}

/* Parses one ACE of `size` bytes at `off`. Returns NULL when it is
 * malformed. */
static SbvAce *
parse_ace (const guint8 *d, gsize off, gsize size)
{
  gsize end = off + size;
  if (size < ACE_HEADER_LEN + 4) return NULL;

  SbvAce *ace = g_new0 (SbvAce, 1);
  ace->type  = d[off];
  ace->flags = d[off + 1];
  ace->mask  = le32 (d + off + 4);
  gsize p = off + 8;

  if (is_object_type (ace->type)) {
    if (p + 4 > end) goto bad;
    guint32 oflags = le32 (d + p);
    p += 4;
    if (oflags & OBJECT_TYPE_PRESENT) {
      if (p + 16 > end) goto bad;
      ace->object_type = sbv_guid_to_string (d + p);
      p += 16;
    }
    if (oflags & INHERITED_TYPE_PRESENT) {
      if (p + 16 > end) goto bad;
      ace->inherited_type = sbv_guid_to_string (d + p);
      p += 16;
    }
  }
  ace->sid = read_sid (d, p, end, NULL);
  if (!ace->sid) goto bad;
  return ace;

bad:
  sbv_ace_free (ace);
  return NULL;
}

/* Parses the ACL at `off`. Returns NULL when it is malformed. */
static GPtrArray *
parse_acl (const guint8 *d, gsize len, gsize off)
{
  if (off + ACL_HEADER_LEN > len) return NULL;
  gsize   size  = le16 (d + off + 2);
  guint16 count = le16 (d + off + 4);
  if (size < ACL_HEADER_LEN || off + size > len) return NULL;

  gsize      end  = off + size;
  gsize      p    = off + ACL_HEADER_LEN;
  GPtrArray *aces = g_ptr_array_new_with_free_func ((GDestroyNotify) sbv_ace_free);
  for (guint i = 0; i < count; i++) {
    if (p + ACE_HEADER_LEN > end) goto bad;
    gsize ace_size = le16 (d + p + 2);
    if (ace_size < ACE_HEADER_LEN || p + ace_size > end) goto bad;
    SbvAce *ace = parse_ace (d, p, ace_size);
    if (!ace) goto bad;
    g_ptr_array_add (aces, ace);
    p += ace_size;
  }
  return aces;

bad:
  g_ptr_array_unref (aces);
  return NULL;
}

SbvSecDesc *
sbv_sd_parse (const guint8 *data, gsize len, GError **error)
{
  if (!data || len < SD_HEADER_LEN || data[0] != 1) {
    g_set_error (error, SBV_ERROR, SBV_ERROR_LDAP, "Not a security descriptor");
    return NULL;
  }
  SbvSecDesc *sd = g_new0 (SbvSecDesc, 1);
  sd->control = le16 (data + 2);
  guint32 owner = le32 (data + 4);
  guint32 group = le32 (data + 8);
  guint32 dacl  = le32 (data + 16);

  if (owner && !(sd->owner = read_sid (data, owner, len, NULL))) goto bad;
  if (group && !(sd->group = read_sid (data, group, len, NULL))) goto bad;
  if ((sd->control & SBV_SD_DACL_PRESENT) && dacl &&
      !(sd->dacl = parse_acl (data, len, dacl)))
    goto bad;
  return sd;

bad:
  sbv_sd_free (sd);
  g_set_error (error, SBV_ERROR, SBV_ERROR_LDAP, "The security descriptor is damaged");
  return NULL;
}

gboolean
sbv_sd_is_protected (const SbvSecDesc *sd)
{
  return sd && (sd->control & SBV_SD_DACL_PROTECTED);
}

gboolean
sbv_ace_is_allow (const SbvAce *ace)
{
  return ace->type == SBV_ACE_ALLOWED || ace->type == SBV_ACE_ALLOWED_OBJECT;
}

gboolean
sbv_ace_is_deny (const SbvAce *ace)
{
  return ace->type == SBV_ACE_DENIED || ace->type == SBV_ACE_DENIED_OBJECT;
}

gboolean
sbv_ace_is_inherited (const SbvAce *ace)
{
  return (ace->flags & SBV_ACE_INHERITED) != 0;
}

const char *
sbv_ace_type_label (const SbvAce *ace)
{
  if (sbv_ace_is_allow (ace)) return "Allow";
  if (sbv_ace_is_deny (ace))  return "Deny";
  if (ace->type == SBV_ACE_AUDIT || ace->type == SBV_ACE_AUDIT_OBJECT) return "Audit";
  return "Other";
}

/* SIDs with no object in the domain partition (MS-DTYP 2.4.2.4). */
static const struct { const char *sid; const char *name; } WELLKNOWN[] = {
  { "S-1-0-0",   "Nobody" },
  { "S-1-1-0",   "Everyone" },
  { "S-1-2-0",   "Local" },
  { "S-1-3-0",   "Creator Owner" },
  { "S-1-3-1",   "Creator Group" },
  { "S-1-3-4",   "Owner Rights" },
  { "S-1-5-1",   "Dialup" },
  { "S-1-5-2",   "Network" },
  { "S-1-5-3",   "Batch" },
  { "S-1-5-4",   "Interactive" },
  { "S-1-5-6",   "Service" },
  { "S-1-5-7",   "Anonymous Logon" },
  { "S-1-5-8",   "Proxy" },
  { "S-1-5-9",   "Enterprise Domain Controllers" },
  { "S-1-5-10",  "Self" },
  { "S-1-5-11",  "Authenticated Users" },
  { "S-1-5-12",  "Restricted" },
  { "S-1-5-13",  "Terminal Server User" },
  { "S-1-5-14",  "Remote Interactive Logon" },
  { "S-1-5-15",  "This Organization" },
  { "S-1-5-17",  "IUSR" },
  { "S-1-5-18",  "System" },
  { "S-1-5-19",  "Local Service" },
  { "S-1-5-20",  "Network Service" },
  { "S-1-5-1000", "Other Organization" },
};

const char *
sbv_sid_wellknown_name (const char *sid)
{
  if (!sid) return NULL;
  for (gsize i = 0; i < G_N_ELEMENTS (WELLKNOWN); i++)
    if (strcmp (sid, WELLKNOWN[i].sid) == 0) return WELLKNOWN[i].name;
  return NULL;
}

/* Generic and standard rights, with the text for each. Directory rights
 * that change meaning with an object GUID are handled apart. */
static const struct { guint32 bit; const char *text; } PLAIN_RIGHTS[] = {
  { SBV_RIGHT_GENERIC_ALL,    "Generic all" },
  { SBV_RIGHT_GENERIC_READ,   "Generic read" },
  { SBV_RIGHT_GENERIC_WRITE,  "Generic write" },
  { SBV_RIGHT_GENERIC_EXEC,   "Generic execute" },
  { SBV_RIGHT_LIST,           "List contents" },
  { SBV_RIGHT_LIST_OBJECT,    "List object" },
  { SBV_RIGHT_DELETE,         "Delete" },
  { SBV_RIGHT_DELETE_TREE,    "Delete subtree" },
  { SBV_RIGHT_READ_CONTROL,   "Read permissions" },
  { SBV_RIGHT_WRITE_DAC,      "Modify permissions" },
  { SBV_RIGHT_WRITE_OWNER,    "Modify owner" },
};

/* Appends `text` to the list in `s`. */
static void
add_word (GString *s, const char *text)
{
  if (s->len) g_string_append (s, ", ");
  g_string_append (s, text);
}

char *
sbv_ace_rights_text (const SbvAce *ace, const char *object_name, SbvGuidKind object_kind)
{
  guint32  m   = ace->mask;
  GString *s   = g_string_new (NULL);
  gboolean obj = ace->object_type != NULL;
  const char *name = object_name ? object_name : ace->object_type;

  if (!obj && (m & SBV_RIGHTS_FULL) == SBV_RIGHTS_FULL) {
    add_word (s, "Full control");
    m &= ~SBV_RIGHTS_FULL;
  }

  if (obj) {
    if (m & SBV_RIGHT_CONTROL_ACCESS) {
      if (object_kind == SBV_GUID_EXTENDED_RIGHT) add_word (s, name);
      else {
        char *t = g_strdup_printf ("Control access to %s", name);
        add_word (s, t);
        g_free (t);
      }
    }
    if (m & SBV_RIGHT_SELF_WRITE) {
      if (object_kind == SBV_GUID_VALIDATED_WRITE) add_word (s, name);
      else {
        char *t = g_strdup_printf ("Validated write to %s", name);
        add_word (s, t);
        g_free (t);
      }
    }
    if ((m & (SBV_RIGHT_READ_PROP | SBV_RIGHT_WRITE_PROP)) ==
        (SBV_RIGHT_READ_PROP | SBV_RIGHT_WRITE_PROP)) {
      char *t = g_strdup_printf ("Read and write %s", name);
      add_word (s, t);
      g_free (t);
    } else if (m & SBV_RIGHT_READ_PROP) {
      char *t = g_strdup_printf ("Read %s", name);
      add_word (s, t);
      g_free (t);
    } else if (m & SBV_RIGHT_WRITE_PROP) {
      char *t = g_strdup_printf ("Write %s", name);
      add_word (s, t);
      g_free (t);
    }
    if ((m & (SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD)) ==
        (SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD)) {
      char *t = g_strdup_printf ("Create and delete %s objects", name);
      add_word (s, t);
      g_free (t);
    } else if (m & SBV_RIGHT_CREATE_CHILD) {
      char *t = g_strdup_printf ("Create %s objects", name);
      add_word (s, t);
      g_free (t);
    } else if (m & SBV_RIGHT_DELETE_CHILD) {
      char *t = g_strdup_printf ("Delete %s objects", name);
      add_word (s, t);
      g_free (t);
    }
    m &= ~(SBV_RIGHT_CONTROL_ACCESS | SBV_RIGHT_SELF_WRITE | SBV_RIGHT_READ_PROP |
           SBV_RIGHT_WRITE_PROP | SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD);
  } else {
    if ((m & SBV_RIGHTS_READ) == SBV_RIGHTS_READ) {
      add_word (s, "Read");
      m &= ~SBV_RIGHTS_READ;
    }
    if ((m & SBV_RIGHTS_WRITE) == SBV_RIGHTS_WRITE) {
      add_word (s, "Write");
      m &= ~SBV_RIGHTS_WRITE;
    }
    if ((m & (SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD)) ==
        (SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD)) {
      add_word (s, "Create and delete all child objects");
      m &= ~(SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD);
    }
    if (m & SBV_RIGHT_CREATE_CHILD)   add_word (s, "Create all child objects");
    if (m & SBV_RIGHT_DELETE_CHILD)   add_word (s, "Delete all child objects");
    if (m & SBV_RIGHT_READ_PROP)      add_word (s, "Read all properties");
    if (m & SBV_RIGHT_WRITE_PROP)     add_word (s, "Write all properties");
    if (m & SBV_RIGHT_SELF_WRITE)     add_word (s, "All validated writes");
    if (m & SBV_RIGHT_CONTROL_ACCESS) add_word (s, "All extended rights");
    m &= ~(SBV_RIGHT_CREATE_CHILD | SBV_RIGHT_DELETE_CHILD | SBV_RIGHT_READ_PROP |
           SBV_RIGHT_WRITE_PROP | SBV_RIGHT_SELF_WRITE | SBV_RIGHT_CONTROL_ACCESS);
  }

  for (gsize i = 0; i < G_N_ELEMENTS (PLAIN_RIGHTS); i++) {
    if (m & PLAIN_RIGHTS[i].bit) {
      add_word (s, PLAIN_RIGHTS[i].text);
      m &= ~PLAIN_RIGHTS[i].bit;
    }
  }
  if (m) {
    char *t = g_strdup_printf ("Other rights 0x%x", m);
    add_word (s, t);
    g_free (t);
  }
  if (!s->len) g_string_append (s, "No rights");
  return g_string_free (s, FALSE);
}

char *
sbv_ace_applies_to (const SbvAce *ace, const char *class_name)
{
  gboolean inherits = (ace->flags & (SBV_ACE_CONTAINER_INHERIT | SBV_ACE_OBJECT_INHERIT)) != 0;
  gboolean only     = (ace->flags & SBV_ACE_INHERIT_ONLY) != 0;
  gboolean one_lvl  = (ace->flags & SBV_ACE_NO_PROPAGATE) != 0;
  const char *cls   = class_name ? class_name : ace->inherited_type;

  if (!inherits) return g_strdup ("This object only");

  if (cls) {
    const char *fmt = one_lvl ? (only ? "Child %s objects"
                                      : "This object and child %s objects")
                              : (only ? "Descendant %s objects"
                                      : "This object and descendant %s objects");
    return g_strdup_printf (fmt, cls);
  }
  if (one_lvl)
    return g_strdup (only ? "Child objects only" : "This object and child objects");
  return g_strdup (only ? "All descendant objects" : "This object and all descendants");
}
