#include "sbv-message-dialog.h"

/* AdwMessageDialog is deprecated from libadwaita 1.6, but EL9 lacks its
 * replacement, AdwAlertDialog. */
G_GNUC_BEGIN_IGNORE_DEPRECATIONS

#define BODY_KEY "sbv-message-body"
#define BOX_KEY  "sbv-message-box"

/* Makes a centred label that wraps anywhere, as libadwaita's own do. */
static GtkWidget *
wrap_label (const char *text, const char *css_class)
{
  GtkWidget *lbl = gtk_label_new (text);
  gtk_label_set_wrap (GTK_LABEL (lbl), TRUE);
  gtk_label_set_wrap_mode (GTK_LABEL (lbl), PANGO_WRAP_WORD_CHAR);
  gtk_label_set_justify (GTK_LABEL (lbl), GTK_JUSTIFY_CENTER);
  gtk_label_set_xalign (GTK_LABEL (lbl), 0.5);
  gtk_widget_add_css_class (lbl, css_class);
  return lbl;
}

GtkWidget *
sbv_message_dialog_new (GtkWindow  *parent,
                        const char *heading,
                        const char *body)
{
  GtkWidget *dlg = adw_message_dialog_new (parent, NULL, NULL);
  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 10);

  if (heading && *heading)
    gtk_box_append (GTK_BOX (box), wrap_label (heading, "title-2"));

  GtkWidget *body_lbl = wrap_label (body, "body");
  gtk_widget_set_visible (body_lbl, body && *body);
  gtk_box_append (GTK_BOX (box), body_lbl);

  g_object_set_data (G_OBJECT (dlg), BODY_KEY, body_lbl);
  g_object_set_data (G_OBJECT (dlg), BOX_KEY, box);
  adw_message_dialog_set_extra_child (ADW_MESSAGE_DIALOG (dlg), box);
  return dlg;
}

void
sbv_message_dialog_set_body (GtkWidget *dialog, const char *body)
{
  GtkWidget *lbl = g_object_get_data (G_OBJECT (dialog), BODY_KEY);
  g_return_if_fail (lbl != NULL);
  gtk_label_set_text (GTK_LABEL (lbl), body ? body : "");
  gtk_widget_set_visible (lbl, body && *body);
}

void
sbv_message_dialog_set_extra_child (GtkWidget *dialog, GtkWidget *child)
{
  GtkWidget *box = g_object_get_data (G_OBJECT (dialog), BOX_KEY);
  g_return_if_fail (box != NULL);
  gtk_widget_set_margin_top (child, 8);
  gtk_box_append (GTK_BOX (box), child);
}

G_GNUC_END_IGNORE_DEPRECATIONS
