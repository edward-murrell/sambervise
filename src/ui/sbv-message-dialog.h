#pragma once

#include <adwaita.h>

G_BEGIN_DECLS

/* AdwMessageDialog with the heading and body in our own wrapping labels.
 *
 * libadwaita measures its built-in heading label at fixed narrow widths
 * while it sizes the dialog, which logs "Trying to measure GtkLabel"
 * warnings for any heading wider than about 100 pixels. These labels wrap
 * instead, so the warnings go away. The result is still an
 * AdwMessageDialog, so add responses and connect "response" as usual. */

/* Creates the dialog. `heading` and `body` may be NULL. */
GtkWidget *sbv_message_dialog_new (GtkWindow  *parent,
                                   const char *heading,
                                   const char *body);

/* Replaces the body text. NULL or "" hides it. */
void sbv_message_dialog_set_body (GtkWidget *dialog, const char *body);

/* Adds a widget below the body, in place of
 * adw_message_dialog_set_extra_child, which would replace the labels. */
void sbv_message_dialog_set_extra_child (GtkWidget *dialog, GtkWidget *child);

G_END_DECLS
