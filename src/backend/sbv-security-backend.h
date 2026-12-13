#pragma once

#include <gio/gio.h>
#include "sbv-connection.h"
#include "../model/sbv-security.h"

G_BEGIN_DECLS

/* Reads an object's permissions (R17). The descriptor comes from
 * nTSecurityDescriptor with the SD_FLAGS control set to owner, group and
 * DACL, which needs no special privilege. SIDs become account names and
 * object GUIDs become schema and extended right names. The GUID names
 * are read once per connection and kept. */

/* A name for an object type GUID. */
typedef struct {
  char        *name;
  SbvGuidKind  kind;
} SbvGuidName;

/* What the read call found. */
typedef struct {
  char        *dn;
  SbvSecDesc  *sd;
  GHashTable  *sid_names;   /* SID → display name */
  GHashTable  *guid_names;  /* lower-case GUID → SbvGuidName, shared */
} SbvSecurityInfo;

void               sbv_security_info_free     (SbvSecurityInfo *info);

/* The display name for `sid`, or the SID itself when it didn't resolve. */
const char        *sbv_security_info_sid_name (const SbvSecurityInfo *info,
                                               const char            *sid);

/* The name for an object type GUID, or NULL when the schema and the
 * extended rights don't list it. */
const SbvGuidName *sbv_security_info_guid     (const SbvSecurityInfo *info,
                                               const char            *guid);

/* Reads the descriptor of the object at `dn` and resolves its names. */
void               sbv_security_read_async    (SbvConnection       *conn,
                                               const char          *dn,
                                               GCancellable        *cancellable,
                                               GAsyncReadyCallback  callback,
                                               gpointer             user_data);
SbvSecurityInfo   *sbv_security_read_finish   (SbvConnection  *conn,
                                               GAsyncResult   *result,
                                               GError        **error);

G_END_DECLS
