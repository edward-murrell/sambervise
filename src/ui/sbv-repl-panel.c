#include "sbv-repl-panel.h"
#include "../backend/sbv-repl-backend.h"

#include <adwaita.h>
#include <string.h>

struct _SbvReplPanel {
  GtkBox         parent;

  SbvConnection *conn;
  guint          load_gen;    /* drops replies from an older load */

  GtkWidget *summary_group;   /* title and the overall state */
  GtkWidget *summary_row;
  GtkWidget *summary_icon;
  GtkWidget *content;         /* one group per partition, rebuilt on load */
};

G_DEFINE_TYPE (SbvReplPanel, sbv_repl_panel, GTK_TYPE_BOX)

/* Reply context: the panel plus the load it belongs to. */
typedef struct {
  SbvReplPanel *self;   /* owned ref */
  guint         gen;
} LoadCtx;

/* Removes every partition group. */
static void
clear_content (SbvReplPanel *self)
{
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (self->content)) != NULL)
    gtk_box_remove (GTK_BOX (self->content), child);
}

/* Sets the summary row's text and icon. `css` is "success", "warning",
 * "error" or NULL for a dim icon. */
static void
set_summary (SbvReplPanel *self, const char *title, const char *subtitle,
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

/* Formats a Unix time as local "YYYY-MM-DD HH:MM:SS". Caller frees. */
static char *
local_time (gint64 t)
{
  GDateTime *dt  = g_date_time_new_from_unix_local (t);
  char      *out = dt ? g_date_time_format (dt, "%Y-%m-%d %H:%M:%S") : g_strdup ("?");
  if (dt) g_date_time_unref (dt);
  return out;
}

/* Builds the subtitle for one link. Caller frees. */
static char *
link_subtitle (const SbvReplLink *l, const char *partner_site,
               const char *own_site, gint64 now)
{
  GString *s = g_string_new (NULL);
  g_string_append (s, l->inbound ? "Pulls changes from this DC" : "Sends change notices to this DC");
  if (partner_site && own_site && g_ascii_strcasecmp (partner_site, own_site) != 0)
    g_string_append_printf (s, " in site %s", partner_site);
  g_string_append (s, ".\n");

  if (sbv_repl_link_failing (l)) {
    const char *why = sbv_repl_error_text (l->result);
    g_string_append_printf (s, "Last attempt failed with error %u", l->result);
    if (why) g_string_append_printf (s, ": %s", why);
    g_string_append (s, ". ");
    if (l->failures > 1)
      g_string_append_printf (s, "%u attempts in a row have failed. ", l->failures);
    if (l->last_success) {
      char *age = sbv_repl_age_text (l->last_success, now);
      g_string_append_printf (s, "Last success %s.", age);
      g_free (age);
    } else {
      g_string_append (s, "It has never succeeded.");
    }
  } else if (l->last_success) {
    char *age = sbv_repl_age_text (l->last_success, now);
    g_string_append_printf (s, "Last success %s.", age);
    g_free (age);
  } else if (l->last_attempt) {
    char *age = sbv_repl_age_text (l->last_attempt, now);
    g_string_append_printf (s, "Last attempt %s.", age);
    g_free (age);
  } else {
    g_string_append (s, "Not tried yet.");
  }
  return g_string_free (s, FALSE);
}

/* Builds one link row. */
static GtkWidget *
link_row (const SbvReplLink *l, const char *own_site, gint64 now)
{
  /* partner_name is "<site>\<server>" when the DC is known. */
  const char *slash  = strchr (l->partner_name, '\\');
  char       *site   = slash ? g_strndup (l->partner_name, slash - l->partner_name) : NULL;
  const char *server = slash ? slash + 1 : l->partner_name;

  GtkWidget *row   = adw_action_row_new ();
  char      *title = g_markup_escape_text (server, -1);
  char      *sub   = link_subtitle (l, site, own_site, now);
  char      *esub  = g_markup_escape_text (sub, -1);
  adw_preferences_row_set_title (ADW_PREFERENCES_ROW (row), title);
  adw_action_row_set_subtitle (ADW_ACTION_ROW (row), esub);
  adw_action_row_set_subtitle_lines (ADW_ACTION_ROW (row), 0);

  gboolean    failing = sbv_repl_link_failing (l);
  gboolean    never   = !l->last_success && !l->last_attempt;
  GtkWidget  *icon    = gtk_image_new_from_icon_name (
      failing ? "dialog-warning-symbolic"
    : never   ? "content-loading-symbolic"
              : "emblem-ok-symbolic");
  gtk_widget_add_css_class (icon, failing ? "error" : never ? "dim-label" : "success");
  adw_action_row_add_prefix (ADW_ACTION_ROW (row), icon);

  GtkWidget *dir = gtk_label_new (l->inbound ? "Inbound" : "Outbound");
  gtk_widget_add_css_class (dir, "dim-label");
  gtk_widget_add_css_class (dir, "caption");
  adw_action_row_add_suffix (ADW_ACTION_ROW (row), dir);

  char *succ = l->last_success ? local_time (l->last_success) : g_strdup ("never");
  char *att  = l->last_attempt ? local_time (l->last_attempt) : g_strdup ("never");
  char *tip  = g_strdup_printf ("Partner: %s\nLast success: %s\nLast attempt: %s\n"
                                "Failures in a row: %u\nPartner DSA GUID: %s",
                                l->partner_name, succ, att, l->failures, l->partner_guid);
  gtk_widget_set_tooltip_text (row, tip);

  g_free (tip);
  g_free (succ);
  g_free (att);
  g_free (title);
  g_free (sub);
  g_free (esub);
  g_free (site);
  return row;
}

/* Status completion: fill in the summary and one group per partition. */
static void
on_status_loaded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  LoadCtx      *ctx  = user_data;
  SbvReplPanel *self = ctx->self;
  GError       *err  = NULL;
  SbvReplStatus *st  = sbv_repl_status_finish (SBV_CONNECTION (source), result, &err);

  if (ctx->gen != self->load_gen) {
    sbv_repl_status_free (st);
    g_clear_error (&err);
    g_object_unref (ctx->self);
    g_free (ctx);
    return;
  }

  clear_content (self);
  if (!st) {
    set_summary (self, "Couldn't read replication status", err->message,
                 "dialog-error-symbolic", "error");
    g_error_free (err);
    g_object_unref (ctx->self);
    g_free (ctx);
    return;
  }

  char *desc = st->site
    ? g_strdup_printf ("Partners of %s, in site %s. Each DC keeps its own list, so "
                       "connect to another DC to see its partners.", st->dc_name, st->site)
    : g_strdup_printf ("Partners of %s. Each DC keeps its own list, so "
                       "connect to another DC to see its partners.", st->dc_name);
  adw_preferences_group_set_description (ADW_PREFERENCES_GROUP (self->summary_group), desc);
  g_free (desc);

  guint failing = 0, never = 0;
  for (guint i = 0; i < st->links->len; i++) {
    SbvReplLink *l = g_ptr_array_index (st->links, i);
    if (sbv_repl_link_failing (l)) failing++;
    else if (!l->last_success && !l->last_attempt) never++;
  }

  if (st->links->len == 0 && st->dc_count <= 1) {
    set_summary (self, "This is the only DC",
                 "There is no other DC to replicate with.",
                 "emblem-ok-symbolic", NULL);
  } else if (st->links->len == 0) {
    set_summary (self, "No replication partners",
                 "This DC has no partners yet, though the forest has other DCs. "
                 "Samba's topology checker adds them within about 15 minutes.",
                 "dialog-warning-symbolic", "warning");
  } else if (failing > 0) {
    char *title = g_strdup_printf ("%u of %u links failing", failing, st->links->len);
    set_summary (self, title,
                 "Check that each DC can resolve and reach the other in DNS. "
                 "To retry now, run samba-tool drs replicate on the DC.",
                 "dialog-warning-symbolic", "error");
    g_free (title);
  } else {
    char *title = g_strdup_printf ("All %u links working", st->links->len);
    char *sub   = never ? g_strdup_printf ("%u %s not been tried yet.", never,
                                           never == 1 ? "link has" : "links have")
                        : g_strdup ("Every link's last attempt succeeded.");
    set_summary (self, title, sub, "emblem-ok-symbolic", "success");
    g_free (title);
    g_free (sub);
  }

  gint64     now   = g_get_real_time () / G_USEC_PER_SEC;
  GtkWidget *group = NULL;
  const char *nc   = NULL;
  for (guint i = 0; i < st->links->len; i++) {
    SbvReplLink *l = g_ptr_array_index (st->links, i);
    if (!nc || g_ascii_strcasecmp (nc, l->nc) != 0) {
      nc    = l->nc;
      group = adw_preferences_group_new ();
      char *label = sbv_repl_nc_label (nc);
      char *t     = g_markup_escape_text (label, -1);
      char *d     = g_markup_escape_text (nc, -1);
      adw_preferences_group_set_title (ADW_PREFERENCES_GROUP (group), t);
      adw_preferences_group_set_description (ADW_PREFERENCES_GROUP (group), d);
      gtk_box_append (GTK_BOX (self->content), group);
      g_free (label);
      g_free (t);
      g_free (d);
    }
    adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), link_row (l, st->site, now));
  }

  sbv_repl_status_free (st);
  g_object_unref (ctx->self);
  g_free (ctx);
}

/* ── Public API ─────────────────────────────────────────────────────────── */

GtkWidget *
sbv_repl_panel_new (void)
{
  return g_object_new (SBV_TYPE_REPL_PANEL, NULL);
}

void
sbv_repl_panel_load (SbvReplPanel *self, SbvConnection *conn)
{
  g_return_if_fail (SBV_IS_REPL_PANEL (self));
  g_set_object (&self->conn, conn);
  self->load_gen++;
  clear_content (self);
  adw_preferences_group_set_description (ADW_PREFERENCES_GROUP (self->summary_group), NULL);
  if (!conn) {
    set_summary (self, "Not connected", NULL, "network-offline-symbolic", NULL);
    return;
  }

  set_summary (self, "Loading…", NULL, "content-loading-symbolic", NULL);
  LoadCtx *ctx = g_new0 (LoadCtx, 1);
  ctx->self    = g_object_ref (self);
  ctx->gen     = self->load_gen;
  sbv_repl_status_async (conn, NULL, on_status_loaded, ctx);
}

/* ── GObject ────────────────────────────────────────────────────────────── */

static void
sbv_repl_panel_dispose (GObject *object)
{
  SbvReplPanel *self = SBV_REPL_PANEL (object);
  g_clear_object (&self->conn);
  G_OBJECT_CLASS (sbv_repl_panel_parent_class)->dispose (object);
}

static void
sbv_repl_panel_class_init (SbvReplPanelClass *klass)
{
  G_OBJECT_CLASS (klass)->dispose = sbv_repl_panel_dispose;
}

/* Builds the page: a summary group, then the partition groups. */
static void
sbv_repl_panel_init (SbvReplPanel *self)
{
  gtk_orientable_set_orientation (GTK_ORIENTABLE (self), GTK_ORIENTATION_VERTICAL);
  gtk_widget_set_vexpand (GTK_WIDGET (self), TRUE);

  GtkWidget *scroll = gtk_scrolled_window_new ();
  gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (scroll),
                                  GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  gtk_widget_set_vexpand (scroll, TRUE);

  GtkWidget *clamp = adw_clamp_new ();
  adw_clamp_set_maximum_size (ADW_CLAMP (clamp), 720);

  GtkWidget *vbox = gtk_box_new (GTK_ORIENTATION_VERTICAL, 24);
  gtk_widget_set_margin_top    (vbox, 24);
  gtk_widget_set_margin_bottom (vbox, 24);
  gtk_widget_set_margin_start  (vbox, 12);
  gtk_widget_set_margin_end    (vbox, 12);

  self->summary_group = adw_preferences_group_new ();
  adw_preferences_group_set_title (ADW_PREFERENCES_GROUP (self->summary_group), "Replication");
  self->summary_row  = adw_action_row_new ();
  adw_action_row_set_subtitle_lines (ADW_ACTION_ROW (self->summary_row), 0);
  self->summary_icon = gtk_image_new ();
  adw_action_row_add_prefix (ADW_ACTION_ROW (self->summary_row), self->summary_icon);
  adw_preferences_group_add (ADW_PREFERENCES_GROUP (self->summary_group), self->summary_row);
  gtk_box_append (GTK_BOX (vbox), self->summary_group);

  self->content = gtk_box_new (GTK_ORIENTATION_VERTICAL, 24);
  gtk_box_append (GTK_BOX (vbox), self->content);

  adw_clamp_set_child (ADW_CLAMP (clamp), vbox);
  gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), clamp);
  gtk_box_append (GTK_BOX (self), scroll);
  set_summary (self, "Not connected", NULL, "network-offline-symbolic", NULL);
}
