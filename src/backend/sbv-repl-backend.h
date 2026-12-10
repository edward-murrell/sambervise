#pragma once

#include <gio/gio.h>
#include "sbv-connection.h"
#include "../model/sbv-repl.h"

G_BEGIN_DECLS

/* Read-only replication status over LDAP. Each DC keeps its own
 * partner list, so this shows the partners of the DC Sambervise is
 * connected to, like `samba-tool drs showrepl` run on that DC. Forcing
 * replication needs DRSUAPI RPC and isn't offered. */

typedef struct {
  char      *dc_name;     /* the connected DC's dnsHostName */
  char      *site;        /* its site, or NULL */
  guint      dc_count;    /* DCs in the forest */
  GPtrArray *links;       /* SbvReplLink, sorted, with nc and partner_name set */
} SbvReplStatus;

void sbv_repl_status_free (SbvReplStatus *status);

/* Reads the connected DC's inbound (repsFrom) and outbound (repsTo)
 * links for every partition it holds. */
void           sbv_repl_status_async  (SbvConnection       *conn,
                                       GCancellable        *cancellable,
                                       GAsyncReadyCallback  callback,
                                       gpointer             user_data);
SbvReplStatus *sbv_repl_status_finish (SbvConnection  *conn,
                                       GAsyncResult   *result,
                                       GError        **error);

G_END_DECLS
