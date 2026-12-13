#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* Windows security descriptors as AD stores them in nTSecurityDescriptor
 * (MS-DTYP 2.4.6, self-relative form). The model reads the owner, group
 * and DACL and turns entries into readable text. It does no I/O. */

/* ACE types (MS-DTYP 2.4.4.1). */
#define SBV_ACE_ALLOWED         0x00
#define SBV_ACE_DENIED          0x01
#define SBV_ACE_AUDIT           0x02
#define SBV_ACE_ALLOWED_OBJECT  0x05
#define SBV_ACE_DENIED_OBJECT   0x06
#define SBV_ACE_AUDIT_OBJECT    0x07

/* ACE flags. */
#define SBV_ACE_OBJECT_INHERIT     0x01
#define SBV_ACE_CONTAINER_INHERIT  0x02
#define SBV_ACE_NO_PROPAGATE       0x04
#define SBV_ACE_INHERIT_ONLY       0x08
#define SBV_ACE_INHERITED          0x10

/* Directory access rights (MS-ADTS 5.1.3.2). */
#define SBV_RIGHT_CREATE_CHILD   0x00000001u
#define SBV_RIGHT_DELETE_CHILD   0x00000002u
#define SBV_RIGHT_LIST           0x00000004u
#define SBV_RIGHT_SELF_WRITE     0x00000008u
#define SBV_RIGHT_READ_PROP      0x00000010u
#define SBV_RIGHT_WRITE_PROP     0x00000020u
#define SBV_RIGHT_DELETE_TREE    0x00000040u
#define SBV_RIGHT_LIST_OBJECT    0x00000080u
#define SBV_RIGHT_CONTROL_ACCESS 0x00000100u
#define SBV_RIGHT_DELETE         0x00010000u
#define SBV_RIGHT_READ_CONTROL   0x00020000u
#define SBV_RIGHT_WRITE_DAC      0x00040000u
#define SBV_RIGHT_WRITE_OWNER    0x00080000u
#define SBV_RIGHT_GENERIC_ALL    0x10000000u
#define SBV_RIGHT_GENERIC_EXEC   0x20000000u
#define SBV_RIGHT_GENERIC_WRITE  0x40000000u
#define SBV_RIGHT_GENERIC_READ   0x80000000u

#define SBV_RIGHTS_FULL   0x000F01FFu
#define SBV_RIGHTS_READ   0x00020094u   /* read permissions, list, read all, list object */
#define SBV_RIGHTS_WRITE  0x00000028u   /* write all, all validated writes */

/* Descriptor control flags. */
#define SBV_SD_DACL_PRESENT    0x0004
#define SBV_SD_DACL_PROTECTED  0x1000

/* One access control entry. GUIDs are lower-case dashed strings. */
typedef struct {
  guint8   type;
  guint8   flags;
  guint32  mask;
  char    *sid;             /* "S-1-…" */
  char    *object_type;     /* the attribute, class, property set or right, or NULL */
  char    *inherited_type;  /* the class of descendant it applies to, or NULL */
} SbvAce;

/* A parsed descriptor. Missing parts are NULL. */
typedef struct {
  guint16    control;
  char      *owner;
  char      *group;
  GPtrArray *dacl;          /* SbvAce, in stored order, or NULL with no DACL */
} SbvSecDesc;

/* What a GUID in an object ACE names. */
typedef enum {
  SBV_GUID_UNKNOWN,
  SBV_GUID_ATTRIBUTE,
  SBV_GUID_CLASS,
  SBV_GUID_PROPERTY_SET,
  SBV_GUID_EXTENDED_RIGHT,
  SBV_GUID_VALIDATED_WRITE,
} SbvGuidKind;

/* Parses a self-relative descriptor. Returns NULL and sets `error` when
 * the bytes don't hold one. Free with sbv_sd_free. */
SbvSecDesc  *sbv_sd_parse          (const guint8  *data,
                                    gsize          len,
                                    GError       **error);
void         sbv_sd_free           (SbvSecDesc    *sd);
void         sbv_ace_free          (SbvAce        *ace);

/* TRUE when the DACL doesn't take entries from the parent. */
gboolean     sbv_sd_is_protected   (const SbvSecDesc *sd);

/* Classifies an ACE. Audit and unknown types are neither. */
gboolean     sbv_ace_is_allow      (const SbvAce *ace);
gboolean     sbv_ace_is_deny       (const SbvAce *ace);
gboolean     sbv_ace_is_inherited  (const SbvAce *ace);

/* "Allow", "Deny", "Audit" or "Other". */
const char  *sbv_ace_type_label    (const SbvAce *ace);

/* The name of a SID that is the same in every domain and has no object
 * in the domain partition, such as Everyone or SELF. Returns NULL for
 * other SIDs. */
const char  *sbv_sid_wellknown_name (const char *sid);

/* What the ACE grants or denies, such as "Read, Write" or "Reset
 * Password". `object_name` and `object_kind` describe the ACE's object
 * type GUID. With no name the GUID stands in. Caller frees. */
char        *sbv_ace_rights_text   (const SbvAce *ace,
                                    const char   *object_name,
                                    SbvGuidKind   object_kind);

/* Which objects the ACE covers, such as "This object and all
 * descendants" or "Descendant user objects". `class_name` names the
 * inherited object type, when the ACE has one. Caller frees. */
char        *sbv_ace_applies_to    (const SbvAce *ace,
                                    const char   *class_name);

G_END_DECLS
