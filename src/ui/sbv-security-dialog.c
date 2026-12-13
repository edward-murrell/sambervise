#include "sbv-security-dialog.h"
#include "../backend/sbv-security-backend.h"

#include <adwaita.h>
#include <string.h>

/* Per-dialog state. Freed when the window is gone and no read is in
 * flight. */
typedef struct {
  SbvConnection *conn;        /* owned ref */
  char          *dn;
  GtkWidget     *stack;       /* "loading" | "error" | "list" */
  GtkWidget     *error_page;
  GtkWidget     *content;     /* box the groups go in */
  GtkWidget     *search_entry;
  GPtrArray     *groups;      /* AdwPreferencesGroup, borrowed */
  int            refs;
  gboolean       alive;
} SecCtx;

/* Takes a reference before dispatching an async call. */
static SecCtx *
ctx_ref (SecCtx *ctx)
{
  ctx->refs++;
  return ctx;
}

/* Drops one reference and frees the context on the last one. */
static void
ctx_unref (SecCtx *ctx)
{
  if (--ctx->refs > 0) return;
  g_object_unref (ctx->conn);
  g_free (ctx->dn);
  g_ptr_array_unref (ctx->groups);
  g_free (ctx);
}

/* Window "destroy": mark the widgets gone and drop the window's ref. */
static void
on_window_destroy (GtkWidget *win, gpointer user_data)
{
  (void) win;
  SecCtx *ctx = user_data;
  ctx->alive = FALSE;
  ctx_unref (ctx);
}

/* Sets a row's title and subtitle as plain text. */
static void
set_row_text (GtkWidget *row, const char *title, const char *subtitle)
{
  char *t = g_markup_escape_text (title ? title : "", -1);
  adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), t);
  g_free (t);
  if (subtitle) {
    char *s = g_markup_escape_text (subtitle, -1);
    adw_action_row_set_subtitle (ADW_ACTION_ROW (row), s);
    g_free (s);
  }
}

/* Builds the tooltip for an entry: its SID, access mask and GUIDs, for
 * comparing with other tools. Caller frees. */
static char *
ace_tooltip (const SbvAce *ace)
{
  GString *s = g_string_new (NULL);
  g_string_append_printf (s, "SID: %s\nAccess mask: 0x%08x\nFlags: 0x%02x",
                          ace->sid, ace->mask, ace->flags);
  if (ace->object_type)
    g_string_append_printf (s, "\nObject type: %s", ace->object_type);
  if (ace->inherited_type)
    g_string_append_printf (s, "\nInherited object type: %s", ace->inherited_type);
  return g_string_free (s, FALSE);
}

/* Builds one entry's row. The row keeps lower-case search text. */
static GtkWidget *
ace_row (const SbvSecurityInfo *info, const SbvAce *ace)
{
  const SbvGuidName *obj = sbv_security_info_guid (info, ace->object_type);
  const SbvGuidName *cls = sbv_security_info_guid (info, ace->inherited_type);
  const char *who    = sbv_security_info_sid_name (info, ace->sid);
  char       *rights = sbv_ace_rights_text (ace, obj ? obj->name : NULL,
                                            obj ? obj->kind : SBV_GUID_UNKNOWN);
  char       *scope  = sbv_ace_applies_to (ace, cls ? cls->name : NULL);
  char       *sub    = g_strdup_printf ("%s\nApplies to: %s", rights, scope);

  GtkWidget *row = adw_action_row_new ();
  set_row_text (row, who, sub);
  adw_action_row_set_subtitle_lines (ADW_ACTION_ROW (row), 0);

  char *tip = ace_tooltip (ace);
  gtk_widget_set_tooltip_text (row, tip);
  g_free (tip);

  GtkWidget *kind = gtk_label_new (sbv_ace_type_label (ace));
  gtk_widget_set_valign (kind, GTK_ALIGN_CENTER);
  if (sbv_ace_is_deny (ace)) gtk_widget_add_css_class (kind, "error");
  else                       gtk_widget_add_css_class (kind, "dim-label");
  adw_action_row_add_suffix (ADW_ACTION_ROW (row), kind);

  char *hay = g_strdup_printf ("%s\n%s\n%s\n%s", who, ace->sid, rights, scope);
  g_object_set_data_full (G_OBJECT (row), "sbv-search", g_utf8_strdown (hay, -1), g_free);
  g_free (hay);
  g_free (rights);
  g_free (scope);
  g_free (sub);
  return row;
}

/* Shows the rows that match the search text and hides groups left
 * empty. */
static void
apply_filter (SecCtx *ctx)
{
  const char *text   = gtk_editable_get_text (GTK_EDITABLE (ctx->search_entry));
  char       *needle = *text ? g_utf8_strdown (text, -1) : NULL;

  for (guint i = 0; i < ctx->groups->len; i++) {
    GtkWidget *group = g_ptr_array_index (ctx->groups, i);
    GPtrArray *rows  = g_object_get_data (G_OBJECT (group), "sbv-rows");
    if (!rows) continue;
    guint shown = 0;
    for (guint j = 0; j < rows->len; j++) {
      GtkWidget  *row = g_ptr_array_index (rows, j);
      const char *hay = g_object_get_data (G_OBJECT (row), "sbv-search");
      gboolean    hit = !needle || (hay && strstr (hay, needle));
      gtk_widget_set_visible (row, hit);
      if (hit) shown++;
    }
    gtk_widget_set_visible (group, shown > 0 || rows->len == 0);
  }
  g_free (needle);
}

/* Re-runs the filter when the search text changes. */
static void
on_search_changed (GtkSearchEntry *entry, gpointer user_data)
{
  (void) entry;
  apply_filter (user_data);
}

/* Builds a group of entry rows titled `title`. When `inherited` is TRUE
 * it takes the inherited entries, otherwise the ones set on the object. */
static GtkWidget *
ace_group (SecCtx *ctx, const SbvSecurityInfo *info, const char *title,
           const char *empty, gboolean inherited)
{
  GtkWidget *group = adw_preferences_group_new ();
  adw_preferences_group_set_title (ADW_PREFERENCES_GROUP (group), title);
  GPtrArray *rows = g_ptr_array_new ();
  GPtrArray *dacl = info->sd->dacl;

  for (guint i = 0; dacl && i < dacl->len; i++) {
    const SbvAce *ace = g_ptr_array_index (dacl, i);
    if (sbv_ace_is_inherited (ace) != inherited) continue;
    GtkWidget *row = ace_row (info, ace);
    adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), row);
    g_ptr_array_add (rows, row);
  }

  char *desc = rows->len ? g_strdup_printf ("%u %s", rows->len,
                                            rows->len == 1 ? "entry" : "entries")
                         : g_strdup (empty);
  adw_preferences_group_set_description (ADW_PREFERENCES_GROUP (group), desc);
  g_free (desc);
  g_object_set_data_full (G_OBJECT (group), "sbv-rows", rows,
                          (GDestroyNotify) g_ptr_array_unref);
  g_ptr_array_add (ctx->groups, group);
  return group;
}

/* Builds the summary group: owner, group and inheritance. */
static GtkWidget *
summary_group (const SbvSecurityInfo *info)
{
  GtkWidget *group = adw_preferences_group_new ();
  const SbvSecDesc *sd = info->sd;

  GtkWidget *owner = adw_action_row_new ();
  set_row_text (owner, "Owner",
                sd->owner ? sbv_security_info_sid_name (info, sd->owner) : "Not shown");
  if (sd->owner) gtk_widget_set_tooltip_text (owner, sd->owner);
  adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), owner);

  GtkWidget *inherit = adw_action_row_new ();
  if (!sd->dacl)
    set_row_text (inherit, "Permissions",
                  "This object has no permission list, so everyone has full access.");
  else if (sbv_sd_is_protected (sd))
    set_row_text (inherit, "Inheritance",
                  "Off. This object doesn't take permissions from its parent.");
  else
    set_row_text (inherit, "Inheritance",
                  "On. This object takes permissions from its parent.");
  adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), inherit);
  return group;
}

/* Read finished: fill the list, or show the error. */
static void
on_read (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SecCtx          *ctx   = user_data;
  GError          *error = NULL;
  SbvSecurityInfo *info  = sbv_security_read_finish (SBV_CONNECTION (source), result, &error);

  if (!ctx->alive) goto out;

  if (!info) {
    adw_status_page_set_description (ADW_STATUS_PAGE (ctx->error_page), error->message);
    gtk_stack_set_visible_child_name (GTK_STACK (ctx->stack), "error");
    goto out;
  }

  gtk_box_append (GTK_BOX (ctx->content), summary_group (info));
  gtk_box_append (GTK_BOX (ctx->content),
                  ace_group (ctx, info, "Set on This Object",
                             "No entries are set on this object.", FALSE));
  gtk_box_append (GTK_BOX (ctx->content),
                  ace_group (ctx, info, "Inherited",
                             "No entries come from parent containers.", TRUE));
  gtk_stack_set_visible_child_name (GTK_STACK (ctx->stack), "list");
  gtk_widget_grab_focus (ctx->search_entry);

out:
  g_clear_error (&error);
  sbv_security_info_free (info);
  ctx_unref (ctx);
}

void
sbv_security_dialog_show (GtkWindow     *parent,
                          SbvConnection *conn,
                          const char    *dn,
                          const char    *label)
{
  if (!conn || !dn) return;

  SecCtx *ctx = g_new0 (SecCtx, 1);
  ctx->conn   = g_object_ref (conn);
  ctx->dn     = g_strdup (dn);
  ctx->groups = g_ptr_array_new ();
  ctx->alive  = TRUE;
  ctx->refs   = 1;

  GtkWidget *win = gtk_window_new ();
  gtk_window_set_title (GTK_WINDOW (win), "Permissions");
  gtk_window_set_modal (GTK_WINDOW (win), TRUE);
  gtk_window_set_default_size (GTK_WINDOW (win), 640, 680);
  if (parent) {
    gtk_window_set_transient_for (GTK_WINDOW (win), parent);
    gtk_window_set_destroy_with_parent (GTK_WINDOW (win), TRUE);
  }

  GtkWidget *vbox   = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
  gtk_window_set_titlebar (GTK_WINDOW (win), adw_header_bar_new ());

  GtkWidget *body = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
  gtk_widget_set_margin_top    (body, 12);
  gtk_widget_set_margin_start  (body, 16);
  gtk_widget_set_margin_end    (body, 16);
  gtk_widget_set_vexpand (body, TRUE);

  char *esc    = g_markup_escape_text (label && *label ? label : dn, -1);
  char *prompt = g_strdup_printf ("Permissions on <b>%s</b>", esc);
  GtkWidget *prompt_lbl = gtk_label_new (NULL);
  gtk_label_set_markup (GTK_LABEL (prompt_lbl), prompt);
  gtk_label_set_xalign (GTK_LABEL (prompt_lbl), 0);
  gtk_label_set_ellipsize (GTK_LABEL (prompt_lbl), PANGO_ELLIPSIZE_END);
  gtk_widget_set_tooltip_text (prompt_lbl, dn);
  g_free (prompt);
  g_free (esc);
  gtk_box_append (GTK_BOX (body), prompt_lbl);

  ctx->search_entry = gtk_search_entry_new ();
  gtk_widget_set_tooltip_text (ctx->search_entry, "Filter by account or right");
  g_signal_connect (ctx->search_entry, "search-changed",
                    G_CALLBACK (on_search_changed), ctx);
  gtk_box_append (GTK_BOX (body), ctx->search_entry);

  ctx->stack = gtk_stack_new ();
  gtk_widget_set_vexpand (ctx->stack, TRUE);
  {
    GtkWidget *sp = gtk_spinner_new ();
    gtk_spinner_start (GTK_SPINNER (sp));
    gtk_widget_set_halign (sp, GTK_ALIGN_CENTER);
    gtk_widget_set_valign (sp, GTK_ALIGN_CENTER);
    gtk_stack_add_named (GTK_STACK (ctx->stack), sp, "loading");
  }
  {
    ctx->error_page = adw_status_page_new ();
    adw_status_page_set_icon_name (ADW_STATUS_PAGE (ctx->error_page),
                                   "dialog-warning-symbolic");
    adw_status_page_set_title (ADW_STATUS_PAGE (ctx->error_page),
                               "Couldn't Read Permissions");
    gtk_stack_add_named (GTK_STACK (ctx->stack), ctx->error_page, "error");
  }
  {
    GtkWidget *scroll = gtk_scrolled_window_new ();
    gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (scroll),
                                    GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    ctx->content = gtk_box_new (GTK_ORIENTATION_VERTICAL, 18);
    gtk_widget_set_margin_top    (ctx->content, 6);
    gtk_widget_set_margin_bottom (ctx->content, 16);
    gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), ctx->content);
    gtk_stack_add_named (GTK_STACK (ctx->stack), scroll, "list");
  }
  gtk_stack_set_visible_child_name (GTK_STACK (ctx->stack), "loading");
  gtk_box_append (GTK_BOX (body), ctx->stack);

  gtk_box_append (GTK_BOX (vbox), body);
  gtk_window_set_child (GTK_WINDOW (win), vbox);
  g_signal_connect (win, "destroy", G_CALLBACK (on_window_destroy), ctx);
  gtk_window_present (GTK_WINDOW (win));

  sbv_security_read_async (conn, dn, NULL, on_read, ctx_ref (ctx));
}
