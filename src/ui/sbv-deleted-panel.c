#include "sbv-deleted-panel.h"
#include "sbv-message-dialog.h"
#include "sbv-move-dialog.h"
#include "sbv-window.h"
#include "../backend/sbv-deleted-backend.h"
#include "../backend/sbv-dn.h"
#include "../model/sbv-search.h"

#include <adwaita.h>
#include <string.h>

struct _SbvDeletedPanel {
  GtkBox          parent;

  SbvConnection  *conn;
  guint           load_gen;      /* drops replies from an older load */
  SbvDeletedList *list;          /* or NULL */
  char           *filter_text;   /* folded search text, or NULL */

  GtkWidget *summary_group;
  GtkWidget *summary_row;
  GtkWidget *summary_icon;
  GtkWidget *search_entry;
  GtkWidget *content;            /* holds the list group, rebuilt on load */
};

G_DEFINE_TYPE (SbvDeletedPanel, sbv_deleted_panel, GTK_TYPE_BOX)

enum { SIGNAL_DIRECTORY_CHANGED, N_SIGNALS };
static guint signals[N_SIGNALS];

/* Reply context: the panel plus the load it belongs to. */
typedef struct {
  SbvDeletedPanel *self;   /* owned ref */
  guint            gen;
} LoadCtx;

/* Restore context: the panel and a copy of the object. */
typedef struct {
  SbvDeletedPanel  *self;  /* owned ref */
  SbvDeletedObject *obj;   /* owned copy */
  gboolean          disable;
} RestoreCtx;

/* Frees a restore context. */
static void
restore_ctx_free (RestoreCtx *ctx)
{
  g_object_unref (ctx->self);
  sbv_deleted_object_free (ctx->obj);
  g_free (ctx);
}

/* Copies a deleted object, so a reload can't free it under a dialog. */
static SbvDeletedObject *
object_copy (const SbvDeletedObject *o)
{
  SbvDeletedObject *c = g_new0 (SbvDeletedObject, 1);
  *c = *o;
  c->dn          = g_strdup (o->dn);
  c->name        = g_strdup (o->name);
  c->sam         = g_strdup (o->sam);
  c->last_parent = g_strdup (o->last_parent);
  return c;
}

/* Shows a toast in the window. */
static void
toast (SbvDeletedPanel *self, const char *text)
{
  GtkWidget *win = gtk_widget_get_ancestor (GTK_WIDGET (self), SBV_TYPE_WINDOW);
  if (win) sbv_window_show_toast (SBV_WINDOW (win), text);
}

/* Returns the panel's top-level window, or NULL. */
static GtkWindow *
parent_window (SbvDeletedPanel *self)
{
  GtkWidget *win = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  return win ? GTK_WINDOW (win) : NULL;
}

/* Sets the summary row's text and icon. `css` is "success", "warning" or
 * NULL for a dim icon. */
static void
set_summary (SbvDeletedPanel *self, const char *title, const char *subtitle,
             const char *icon, const char *css)
{
  char *t = g_markup_escape_text (title ? title : "", -1);
  char *s = g_markup_escape_text (subtitle ? subtitle : "", -1);
  adw_preferences_row_set_title (ADW_PREFERENCES_ROW (self->summary_row), t);
  adw_action_row_set_subtitle (ADW_ACTION_ROW (self->summary_row), s);
  g_free (t);
  g_free (s);
  gtk_image_set_from_icon_name (GTK_IMAGE (self->summary_icon), icon);
  const char *classes[] = { "success", "warning", "error", "dim-label" };
  for (guint i = 0; i < G_N_ELEMENTS (classes); i++)
    gtk_widget_remove_css_class (self->summary_icon, classes[i]);
  gtk_widget_add_css_class (self->summary_icon, css ? css : "dim-label");
}

/* TRUE when the object's old container was itself deleted, so it can't
 * go back there. */
static gboolean
parent_is_deleted (const SbvDeletedObject *o)
{
  return !o->last_parent || strstr (o->last_parent, "\\0ADEL:")
      || strstr (o->last_parent, "CN=Deleted Objects,");
}

/* Describes a container as a path below the domain, such as "Users" or
 * "Sales/Sydney". Caller frees. */
static char *
container_path (SbvDeletedPanel *self, const char *dn)
{
  const char *base = self->conn ? sbv_connection_get_base_dn (self->conn) : NULL;
  char **parts = dn && base ? sbv_dn_path_components (dn, base) : NULL;
  char  *out   = !parts           ? g_strdup (dn ? dn : "?")
               : !parts[0]        ? g_strdup ("the domain root")
                                  : g_strjoinv ("/", parts);
  g_strfreev (parts);
  return out;
}

/* Says what comes back with a restore. */
static const char *
restore_note (const SbvDeletedObject *o)
{
  if (!o->recycled)
    return "It comes back with its attributes and group memberships.";
  switch (o->kind) {
    case SBV_DELETED_USER:
    case SBV_DELETED_COMPUTER:
      return "Only its name, SID and account flags were kept. It comes back "
             "disabled, with no password and no groups apart from its primary "
             "group. Set a password and add its groups again before enabling it.";
    case SBV_DELETED_GROUP:
      return "Only its name and SID were kept. Add its members again.";
    default:
      return "Only its name was kept. Fill in its other details again.";
  }
}

static void reload (SbvDeletedPanel *self);

/* Restore completion: report, reload, and tell the window. */
static void
on_restored (GObject *source, GAsyncResult *result, gpointer user_data)
{
  RestoreCtx      *ctx  = user_data;
  SbvDeletedPanel *self = ctx->self;
  GError          *err  = NULL;
  char            *dn   = sbv_deleted_restore_finish (SBV_CONNECTION (source), result, &err);

  if (dn) {
    char *path = container_path (self, NULL);
    char *parent = NULL;
    sbv_dn_split (dn, NULL, &parent);
    g_free (path);
    path = container_path (self, parent);
    char *msg = ctx->disable
      ? g_strdup_printf ("Restored %s to %s, disabled", ctx->obj->name, path)
      : g_strdup_printf ("Restored %s to %s", ctx->obj->name, path);
    toast (self, msg);
    g_free (msg);
    g_free (path);
    g_free (parent);
    g_free (dn);
    reload (self);
    g_signal_emit (self, signals[SIGNAL_DIRECTORY_CHANGED], 0);
  } else {
    G_GNUC_BEGIN_IGNORE_DEPRECATIONS
    GtkWidget *dlg = sbv_message_dialog_new (parent_window (self), "Couldn't restore",
                                             err->message);
    adw_message_dialog_add_response (ADW_MESSAGE_DIALOG (dlg), "close", "_Close");
    G_GNUC_END_IGNORE_DEPRECATIONS
    gtk_window_present (GTK_WINDOW (dlg));
    g_error_free (err);
    /* An error that came after the restore still changed the directory. */
    reload (self);
  }
  restore_ctx_free (ctx);
}

/* Starts the restore of `ctx->obj` into `parent_dn`. Takes `ctx`. */
static void
start_restore (RestoreCtx *ctx, const char *parent_dn)
{
  if (!ctx->self->conn) {
    restore_ctx_free (ctx);
    return;
  }
  sbv_deleted_restore_async (ctx->self->conn, ctx->obj, parent_dn, ctx->disable,
                             NULL, on_restored, ctx);
}

/* "Restore Elsewhere…" picked a container. The picker frees its own
 * context when it closes, so the restore gets a copy. */
static void
on_elsewhere_picked (SbvConnection *conn, const char *new_dn, gpointer user_data)
{
  (void) conn;
  RestoreCtx *src = user_data;
  RestoreCtx *ctx = g_new0 (RestoreCtx, 1);
  ctx->self    = g_object_ref (src->self);
  ctx->obj     = object_copy (src->obj);
  ctx->disable = src->disable;
  start_restore (ctx, new_dn);
}

/* The restore dialog's answer. */
static void
on_restore_response (AdwMessageDialog *dlg, const char *response, gpointer user_data)
{
  (void) dlg;
  RestoreCtx *ctx = user_data;
  if (g_strcmp0 (response, "restore") == 0) {
    start_restore (ctx, ctx->obj->last_parent);
  } else if (g_strcmp0 (response, "elsewhere") == 0 && ctx->self->conn) {
    SbvDeletedPanel *self   = ctx->self;
    const char      *start  = parent_is_deleted (ctx->obj) ? NULL : ctx->obj->last_parent;
    char            *label  = g_strdup_printf ("the restored %s", ctx->obj->name);
    sbv_move_dialog_choose (parent_window (self), self->conn, label, start,
                            on_elsewhere_picked, ctx, (GDestroyNotify) restore_ctx_free);
    g_free (label);
  } else {
    restore_ctx_free (ctx);
  }
}

/* Row's Restore button: confirm, and offer another container. */
static void
on_restore_clicked (GtkButton *btn, gpointer user_data)
{
  SbvDeletedPanel  *self = SBV_DELETED_PANEL (user_data);
  SbvDeletedObject *obj  = g_object_get_data (G_OBJECT (btn), "sbv-deleted");
  if (!obj || !self->conn) return;

  RestoreCtx *ctx = g_new0 (RestoreCtx, 1);
  ctx->self    = g_object_ref (self);
  ctx->obj     = object_copy (obj);
  ctx->disable = obj->recycled &&
                 (obj->kind == SBV_DELETED_USER || obj->kind == SBV_DELETED_COMPUTER);

  gboolean gone = parent_is_deleted (obj);
  char *path    = gone ? NULL : container_path (self, obj->last_parent);
  char *where   = gone
    ? g_strdup ("Its old container was deleted too. Restore that first, or pick another container.")
    : g_strdup_printf ("It goes back to %s.", path);
  char *heading = g_strdup_printf ("Restore %s?", obj->name);
  char *body    = g_strdup_printf ("%s\n\n%s", where, restore_note (obj));

  G_GNUC_BEGIN_IGNORE_DEPRECATIONS
  GtkWidget *dlg = sbv_message_dialog_new (parent_window (self), heading, body);
  adw_message_dialog_add_response (ADW_MESSAGE_DIALOG (dlg), "cancel", "_Cancel");
  adw_message_dialog_add_response (ADW_MESSAGE_DIALOG (dlg), "elsewhere", "Restore _Elsewhere…");
  adw_message_dialog_add_response (ADW_MESSAGE_DIALOG (dlg), "restore", "_Restore");
  adw_message_dialog_set_response_appearance (ADW_MESSAGE_DIALOG (dlg), "restore",
                                              ADW_RESPONSE_SUGGESTED);
  adw_message_dialog_set_response_enabled (ADW_MESSAGE_DIALOG (dlg), "restore", !gone);
  adw_message_dialog_set_default_response (ADW_MESSAGE_DIALOG (dlg), gone ? "elsewhere" : "restore");
  adw_message_dialog_set_close_response (ADW_MESSAGE_DIALOG (dlg), "cancel");
  G_GNUC_END_IGNORE_DEPRECATIONS
  g_signal_connect (dlg, "response", G_CALLBACK (on_restore_response), ctx);
  gtk_window_present (GTK_WINDOW (dlg));

  g_free (path);
  g_free (where);
  g_free (heading);
  g_free (body);
}

/* Formats a Unix time as local "YYYY-MM-DD HH:MM". Caller frees. */
static char *
local_time (gint64 t)
{
  GDateTime *dt  = g_date_time_new_from_unix_local (t);
  char      *out = dt ? g_date_time_format (dt, "%Y-%m-%d %H:%M") : g_strdup ("?");
  if (dt) g_date_time_unref (dt);
  return out;
}

/* Icon for a kind of object. */
static const char *
kind_icon (SbvDeletedKind kind)
{
  switch (kind) {
    case SBV_DELETED_USER:     return "avatar-default-symbolic";
    case SBV_DELETED_COMPUTER: return "computer-symbolic";
    case SBV_DELETED_GROUP:    return "system-users-symbolic";
    case SBV_DELETED_CONTACT:  return "contact-new-symbolic";
    case SBV_DELETED_OU:       return "folder-symbolic";
    case SBV_DELETED_OTHER:
    default:                   return "text-x-generic-symbolic";
  }
}

/* Builds one object's row. */
static GtkWidget *
object_row (SbvDeletedPanel *self, SbvDeletedObject *o)
{
  GtkWidget *row = adw_action_row_new ();
  char *title = g_markup_escape_text (o->name, -1);
  adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), title);
  g_free (title);

  GString *sub = g_string_new (sbv_deleted_kind_label (o->kind));
  if (o->sam) g_string_append_printf (sub, " · %s", o->sam);
  if (parent_is_deleted (o)) {
    g_string_append (sub, " · its container was deleted too");
  } else {
    char *path = container_path (self, o->last_parent);
    g_string_append_printf (sub, " · was in %s", path);
    g_free (path);
  }
  if (o->deleted) {
    char *when = local_time (o->deleted);
    g_string_append_printf (sub, " · deleted %s", when);
    g_free (when);
  }
  char *esub = g_markup_escape_text (sub->str, -1);
  adw_action_row_set_subtitle (ADW_ACTION_ROW (row), esub);
  g_free (esub);
  g_string_free (sub, TRUE);
  gtk_widget_set_tooltip_text (row, o->dn);

  adw_action_row_add_prefix (ADW_ACTION_ROW (row), gtk_image_new_from_icon_name (kind_icon (o->kind)));

  GtkWidget *btn = gtk_button_new_with_label ("Restore…");
  gtk_widget_set_valign (btn, GTK_ALIGN_CENTER);
  g_object_set_data (G_OBJECT (btn), "sbv-deleted", o);
  g_signal_connect (btn, "clicked", G_CALLBACK (on_restore_clicked), self);
  adw_action_row_add_suffix (ADW_ACTION_ROW (row), btn);
  return row;
}

/* Rebuilds the list from `self->list` and the search text. */
static void
fill_list (SbvDeletedPanel *self)
{
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (self->content)) != NULL)
    gtk_box_remove (GTK_BOX (self->content), child);
  if (!self->list) return;

  GtkWidget *group = adw_preferences_group_new ();
  guint      shown = 0;
  for (guint i = 0; i < self->list->objects->len; i++) {
    SbvDeletedObject *o = g_ptr_array_index (self->list->objects, i);
    const char *fields[] = { o->name, o->sam, o->last_parent,
                             sbv_deleted_kind_label (o->kind) };
    if (!sbv_search_matches (self->filter_text, fields, G_N_ELEMENTS (fields))) continue;
    adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), object_row (self, o));
    shown++;
  }
  if (shown == 0) {
    GtkWidget *none = adw_action_row_new ();
    adw_preferences_row_set_title (ADW_PREFERENCES_ROW (none),
        self->list->objects->len ? "No deleted objects match" : "No deleted objects");
    adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), none);
  }
  gtk_box_append (GTK_BOX (self->content), group);
}

/* List completion: show the Recycle Bin state and the objects. */
static void
on_list_loaded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  LoadCtx         *ctx  = user_data;
  SbvDeletedPanel *self = ctx->self;
  GError          *err  = NULL;
  SbvDeletedList  *list = sbv_deleted_list_finish (SBV_CONNECTION (source), result, &err);

  if (ctx->gen != self->load_gen) {
    sbv_deleted_list_free (list);
    g_clear_error (&err);
  } else if (!list) {
    set_summary (self, "Couldn't read deleted objects", err->message,
                 "dialog-error-symbolic", "error");
    g_error_free (err);
  } else {
    g_clear_pointer (&self->list, sbv_deleted_list_free);
    self->list = list;
    if (list->recycle_bin)
      set_summary (self, "Recycle Bin on",
                   "Restored objects come back with their attributes and group "
                   "memberships, until they pass the deleted object lifetime.",
                   "emblem-ok-symbolic", "success");
    else
      set_summary (self, "Recycle Bin off",
                   "Deleted objects keep only their name, SID and account flags. "
                   "A restored user or computer needs a new password and its groups "
                   "again. Samba removes deleted objects for good after 180 days by "
                   "default.",
                   "dialog-information-symbolic", NULL);
    fill_list (self);
  }
  g_object_unref (ctx->self);
  g_free (ctx);
}

/* Starts a fresh load. */
static void
reload (SbvDeletedPanel *self)
{
  self->load_gen++;
  if (!self->conn) {
    g_clear_pointer (&self->list, sbv_deleted_list_free);
    fill_list (self);
    set_summary (self, "Not connected", NULL, "network-offline-symbolic", NULL);
    return;
  }
  set_summary (self, "Loading…", NULL, "content-loading-symbolic", NULL);
  LoadCtx *ctx = g_new0 (LoadCtx, 1);
  ctx->self    = g_object_ref (self);
  ctx->gen     = self->load_gen;
  sbv_deleted_list_async (self->conn, NULL, on_list_loaded, ctx);
}

/* Re-filters the list as the search text changes. */
static void
on_search_changed (GtkSearchEntry *entry, gpointer user_data)
{
  SbvDeletedPanel *self = SBV_DELETED_PANEL (user_data);
  g_free (self->filter_text);
  self->filter_text = sbv_search_fold (gtk_editable_get_text (GTK_EDITABLE (entry)));
  fill_list (self);
}

/* ── Public API ─────────────────────────────────────────────────────────── */

GtkWidget *
sbv_deleted_panel_new (void)
{
  return g_object_new (SBV_TYPE_DELETED_PANEL, NULL);
}

void
sbv_deleted_panel_load (SbvDeletedPanel *self, SbvConnection *conn)
{
  g_return_if_fail (SBV_IS_DELETED_PANEL (self));
  g_set_object (&self->conn, conn);
  g_clear_pointer (&self->list, sbv_deleted_list_free);
  fill_list (self);
  reload (self);
}

/* ── GObject ────────────────────────────────────────────────────────────── */

static void
sbv_deleted_panel_dispose (GObject *object)
{
  SbvDeletedPanel *self = SBV_DELETED_PANEL (object);
  g_clear_object (&self->conn);
  g_clear_pointer (&self->list, sbv_deleted_list_free);
  g_clear_pointer (&self->filter_text, g_free);
  G_OBJECT_CLASS (sbv_deleted_panel_parent_class)->dispose (object);
}

/* Registers dispose and the "directory-changed" signal. */
static void
sbv_deleted_panel_class_init (SbvDeletedPanelClass *klass)
{
  G_OBJECT_CLASS (klass)->dispose = sbv_deleted_panel_dispose;
  signals[SIGNAL_DIRECTORY_CHANGED] =
    g_signal_new ("directory-changed", G_TYPE_FROM_CLASS (klass), G_SIGNAL_RUN_LAST,
                  0, NULL, NULL, NULL, G_TYPE_NONE, 0);
}

/* Builds the page: a summary group, a search box, then the list. */
static void
sbv_deleted_panel_init (SbvDeletedPanel *self)
{
  gtk_orientable_set_orientation (GTK_ORIENTABLE (self), GTK_ORIENTATION_VERTICAL);
  gtk_widget_set_vexpand (GTK_WIDGET (self), TRUE);

  GtkWidget *scroll = gtk_scrolled_window_new ();
  gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (scroll),
                                  GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  gtk_widget_set_vexpand (scroll, TRUE);

  GtkWidget *clamp = adw_clamp_new ();
  adw_clamp_set_maximum_size (ADW_CLAMP (clamp), 720);

  GtkWidget *vbox = gtk_box_new (GTK_ORIENTATION_VERTICAL, 18);
  gtk_widget_set_margin_top    (vbox, 24);
  gtk_widget_set_margin_bottom (vbox, 24);
  gtk_widget_set_margin_start  (vbox, 12);
  gtk_widget_set_margin_end    (vbox, 12);

  self->summary_group = adw_preferences_group_new ();
  adw_preferences_group_set_title (ADW_PREFERENCES_GROUP (self->summary_group), "Deleted Objects");
  self->summary_row  = adw_action_row_new ();
  adw_action_row_set_subtitle_lines (ADW_ACTION_ROW (self->summary_row), 0);
  self->summary_icon = gtk_image_new ();
  adw_action_row_add_prefix (ADW_ACTION_ROW (self->summary_row), self->summary_icon);
  adw_preferences_group_add (ADW_PREFERENCES_GROUP (self->summary_group), self->summary_row);
  gtk_box_append (GTK_BOX (vbox), self->summary_group);

  self->search_entry = gtk_search_entry_new ();
  gtk_widget_set_tooltip_text (self->search_entry, "Search names, account names and old containers");
  g_signal_connect (self->search_entry, "search-changed", G_CALLBACK (on_search_changed), self);
  gtk_box_append (GTK_BOX (vbox), self->search_entry);

  self->content = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
  gtk_box_append (GTK_BOX (vbox), self->content);

  adw_clamp_set_child (ADW_CLAMP (clamp), vbox);
  gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), clamp);
  gtk_box_append (GTK_BOX (self), scroll);
  set_summary (self, "Not connected", NULL, "network-offline-symbolic", NULL);
}
