#pragma once

#include <gtk/gtk.h>
#include "../backend/sbv-connection.h"

G_BEGIN_DECLS

#define SBV_TYPE_REPL_PANEL (sbv_repl_panel_get_type ())
G_DECLARE_FINAL_TYPE (SbvReplPanel, sbv_repl_panel, SBV, REPL_PANEL, GtkBox)

/* Read-only replication status page. Shows the connected DC's inbound
 * and outbound partners for each partition, with the last success, the
 * last error and the count of failures in a row. */
GtkWidget *sbv_repl_panel_new  (void);
void       sbv_repl_panel_load (SbvReplPanel *self, SbvConnection *conn);

G_END_DECLS
