#pragma once

#include <gtk/gtk.h>
#include "../backend/sbv-connection.h"

G_BEGIN_DECLS

#define SBV_TYPE_DELETED_PANEL (sbv_deleted_panel_get_type ())
G_DECLARE_FINAL_TYPE (SbvDeletedPanel, sbv_deleted_panel, SBV, DELETED_PANEL, GtkBox)

/* Deleted Objects page. Lists the domain's deleted objects, newest first,
 * and restores one to its old container or another. Emits
 * "directory-changed" after a restore so the other pages reload. */
GtkWidget *sbv_deleted_panel_new  (void);
void       sbv_deleted_panel_load (SbvDeletedPanel *self, SbvConnection *conn);

G_END_DECLS
