#pragma once

#include <gio/gio.h>
#include "sbv-connection.h"
#include "../model/sbv-deleted.h"

G_BEGIN_DECLS

/* Deleted objects in the domain partition (R18). Lists them with the
 * show-deleted control and restores them by removing isDeleted and
 * giving a new DN, as MS-ADTS 3.1.1.5.3.7 describes. Samba allows this
 * with the Recycle Bin off. The object then keeps only a few attributes:
 * its name, SID, GUID and account flags. */

/* What the list call found. */
typedef struct {
  GPtrArray *objects;       /* SbvDeletedObject, newest first */
  gboolean   recycle_bin;   /* the forest has the Recycle Bin enabled */
} SbvDeletedList;

void            sbv_deleted_list_free   (SbvDeletedList *list);

/* Lists the objects in CN=Deleted Objects,<base>. */
void            sbv_deleted_list_async  (SbvConnection       *conn,
                                         GCancellable        *cancellable,
                                         GAsyncReadyCallback  callback,
                                         gpointer             user_data);
SbvDeletedList *sbv_deleted_list_finish (SbvConnection  *conn,
                                         GAsyncResult   *result,
                                         GError        **error);

/* Restores `obj` into the container `parent_dn` under its old name. When
 * `disable` is TRUE and the object has account flags, the account is
 * disabled afterwards, since a recycled account comes back without a
 * password. The finish call returns the new DN, which the caller frees. */
void            sbv_deleted_restore_async  (SbvConnection          *conn,
                                            const SbvDeletedObject *obj,
                                            const char             *parent_dn,
                                            gboolean                disable,
                                            GCancellable           *cancellable,
                                            GAsyncReadyCallback     callback,
                                            gpointer                user_data);
char           *sbv_deleted_restore_finish (SbvConnection  *conn,
                                            GAsyncResult   *result,
                                            GError        **error);

G_END_DECLS
