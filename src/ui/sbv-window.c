#include "sbv-window.h"
#include "sbv-connect-dialog.h"
#include "sbv-password-dialog.h"
#include "sbv-users-panel.h"
#include "sbv-groups-panel.h"
#include "sbv-computers-panel.h"
#include "sbv-contacts-panel.h"
#include "sbv-ous-panel.h"
#include "sbv-ldap-panel.h"
#include "sbv-domain-panel.h"
#include "sbv-sites-panel.h"
#include "sbv-repl-panel.h"
#include "sbv-deleted-panel.h"
#include "sbv-dns-panel.h"
#include "../backend/sbv-idmap-hints.h"
#include "../backend/sbv-krb.h"

#include <krb5.h>

struct _SbvWindow {
  AdwApplicationWindow  parent;

  /* Template children */
  AdwToastOverlay      *toast_overlay;
  GtkStack             *content_stack;
  GtkListBox           *profiles_list;
  GtkListBox           *nav_list;
  GtkListBoxRow        *nav_users_row;
  GtkListBoxRow        *nav_groups_row;
  GtkListBoxRow        *nav_computers_row;
  GtkListBoxRow        *nav_contacts_row;
  GtkListBoxRow        *nav_ous_row;
  GtkListBoxRow        *nav_domain_row;
  GtkListBoxRow        *nav_sites_row;
  GtkListBoxRow        *nav_repl_row;
  GtkListBoxRow        *nav_deleted_row;
  GtkListBoxRow        *nav_dns_row;
  GtkListBoxRow        *nav_ldap_row;
  GtkWidget            *nav_separator;
  GtkButton            *add_conn_btn;
  GtkSpinner           *spinner;

  /* Status bar (bottom) */
  GtkWidget            *status_separator;
  GtkWidget            *status_bar;
  GtkWidget            *status_server_label;
  GtkWidget            *status_principal_label;
  GtkWidget            *status_idmap_label;

  /* Runtime state */
  GListStore           *profiles_store;  /* owned */
  SbvConnection        *conn;
  SbvProfile           *active_profile;
  SbvUsersPanel        *users_panel;
  SbvGroupsPanel       *groups_panel;
  SbvComputersPanel    *computers_panel;
  SbvContactsPanel     *contacts_panel;
  SbvOusPanel          *ous_panel;
  SbvLdapPanel         *ldap_panel;
  SbvDomainPanel       *domain_panel;
  SbvSitesPanel        *sites_panel;
  SbvReplPanel         *repl_panel;
  SbvDeletedPanel      *deleted_panel;
  SbvDnsPanel          *dns_panel;

  /* Right-click menu on the profile rows */
  GtkWidget            *profile_menu;     /* GtkPopoverMenu, child of profiles_list */
  SbvProfile           *menu_profile;     /* the row the menu opened on */
};

G_DEFINE_TYPE (SbvWindow, sbv_window, ADW_TYPE_APPLICATION_WINDOW)

/* Forward declare */
void sbv_window_on_connected (SbvWindow *self, SbvConnection *conn, SbvProfile *profile);
static void rebuild_profiles_list (SbvWindow *self);
static void on_edit_profile_clicked (GtkButton *btn, gpointer user_data);
static void on_profile_right_click (GtkGestureClick *gesture, int n_press,
                                    double x, double y, gpointer user_data);

/* ── Status bar ─────────────────────────────────────────────────────────── */

/* Reads the default Kerberos credential cache and returns the bound
 * principal in canonical form (e.g. `alice@EXAMPLE.COM`). Returns NULL
 * if no cache is present, no creds, or any libkrb5 step fails — caller
 * frees with g_free. This is a quick, blocking syscall-shaped read, so
 * we run it on the main thread; if it ever turns out to stall we can
 * push it onto a worker. */
static char *
read_default_krb5_principal (void)
{
  krb5_context     ctx       = NULL;
  krb5_ccache      cc        = NULL;
  krb5_principal   princ     = NULL;
  char            *unparsed  = NULL;
  char            *out       = NULL;

  if (krb5_init_context (&ctx) != 0)
    return NULL;
  if (krb5_cc_default (ctx, &cc) == 0 &&
      krb5_cc_get_principal (ctx, cc, &princ) == 0 &&
      krb5_unparse_name (ctx, princ, &unparsed) == 0)
    out = g_strdup (unparsed);

  if (unparsed) krb5_free_unparsed_name (ctx, unparsed);
  if (princ)    krb5_free_principal     (ctx, princ);
  if (cc)       krb5_cc_close           (ctx, cc);
  krb5_free_context (ctx);
  return out;
}

/* Writes the server (host:port) and bound identity into the status bar.
 * Kerberos: reads the local credential cache to format
 * "Authentication: Kerberos (<principal>)". Simple: shows the bind DN.
 * The UID/GID range is filled in separately once the async hints probe
 * returns. */
static void
status_bar_update_identity (SbvWindow *self)
{
  if (!self->conn || !self->active_profile) return;

  const char *host = sbv_connection_get_host (self->conn);
  int         port = sbv_profile_get_port    (self->active_profile);
  char *server = g_strdup_printf ("Server: %s:%d", host ?: "?", port);
  gtk_label_set_text (GTK_LABEL (self->status_server_label), server);
  g_free (server);

  char *text = NULL;
  if (sbv_profile_get_auth_type (self->active_profile) == SBV_AUTH_KERBEROS) {
    char *princ = read_default_krb5_principal ();
    text = princ
      ? g_strdup_printf ("Authentication: Kerberos (%s)", princ)
      : g_strdup        ("Authentication: Kerberos");
    g_free (princ);
  } else {
    const char *bind = sbv_profile_get_bind_dn (self->active_profile);
    text = g_strdup_printf ("Bind DN: %s", bind && *bind ? bind : "(simple)");
  }
  gtk_label_set_text (GTK_LABEL (self->status_principal_label), text);
  g_free (text);

  /* Idmap label seeded with a placeholder until the probe returns. */
  gtk_label_set_text (GTK_LABEL (self->status_idmap_label), "UID/GID: …");

  gtk_widget_set_visible (self->status_separator, TRUE);
  gtk_widget_set_visible (self->status_bar,       TRUE);
}

/* Async-completion: format the resolved range (and source) into the
 * status bar. Profile-only fallback applies on probe failure so the
 * label still says something meaningful. */
static void
on_status_idmap_loaded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvWindow     *self = SBV_WINDOW (user_data);
  SbvConnection *conn = SBV_CONNECTION (source);
  GError        *err  = NULL;

  /* Bail if the user has since disconnected/reconnected. */
  if (self->conn != conn) {
    SbvIdmapHints *h = sbv_idmap_hints_query_finish (conn, result, &err);
    g_clear_pointer (&h, sbv_idmap_hints_free);
    if (err) g_error_free (err);
    return;
  }

  SbvIdmapHints *h = sbv_idmap_hints_query_finish (conn, result, &err);
  if (!h) {
    if (err) g_error_free (err);
    h = sbv_idmap_hints_from_profile (self->active_profile);
  }

  GString *s = g_string_new (NULL);
  g_string_append_printf (s,
    "UID %" G_GINT64_FORMAT "–%" G_GINT64_FORMAT
    "   ·   GID %" G_GINT64_FORMAT "–%" G_GINT64_FORMAT,
    h->uid_min, h->uid_max, h->gid_min, h->gid_max);
  if (h->source && *h->source)
    g_string_append_printf (s, "   ·   %s", h->source);
  gtk_label_set_text (GTK_LABEL (self->status_idmap_label), s->str);
  g_string_free (s, TRUE);

  char *record = sbv_idmap_hints_describe_record (h);
  char *tip    = g_strdup_printf ("hostadmin ID mapping record: %s",
                                  record ? record : "none in this domain");
  gtk_widget_set_tooltip_text (self->status_idmap_label, tip);
  g_free (tip);
  g_free (record);

  sbv_users_panel_set_idmap_hints  (self->users_panel,  h);
  sbv_groups_panel_set_idmap_hints (self->groups_panel, h);
  sbv_idmap_hints_free (h);
}

/* ── Profile row construction ───────────────────────────────────────────── */

/* Builds one sidebar profile row. The row is clickable to connect; a small
 * pencil button on the trailing edge opens the edit dialog. The button
 * consumes its own gesture so clicking it does not trigger row-activated. */
static GtkWidget *
make_profile_row (SbvWindow *self, SbvProfile *profile, SbvProfile *active)
{
  GtkWidget *row = gtk_list_box_row_new ();
  g_object_set_data_full (G_OBJECT (row), "sbv-profile",
                           g_object_ref (profile), g_object_unref);

  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_widget_set_margin_top    (box, 7);
  gtk_widget_set_margin_bottom (box, 7);
  gtk_widget_set_margin_start  (box, 12);
  gtk_widget_set_margin_end    (box, 8);

  gboolean is_active = active &&
    g_str_equal (sbv_profile_get_name (profile) ?: "",
                 sbv_profile_get_name (active)  ?: "");

  GtkWidget *dot = gtk_image_new_from_icon_name (
    is_active ? "emblem-ok-symbolic" : "media-record-symbolic");
  gtk_widget_add_css_class (dot, is_active ? "success" : "dim-label");
  gtk_image_set_pixel_size (GTK_IMAGE (dot), 10);
  gtk_box_append (GTK_BOX (box), dot);

  GtkWidget *text_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 1);
  gtk_widget_set_hexpand (text_box, TRUE);

  const char *name = sbv_profile_get_name (profile);
  GtkWidget *name_lbl = gtk_label_new (name ? name : "(unnamed)");
  gtk_label_set_xalign (GTK_LABEL (name_lbl), 0);
  gtk_label_set_ellipsize (GTK_LABEL (name_lbl), PANGO_ELLIPSIZE_END);
  gtk_box_append (GTK_BOX (text_box), name_lbl);

  const char *host = sbv_profile_get_host (profile);
  if (host) {
    char *sub = g_strdup_printf ("%s:%d", host, sbv_profile_get_port (profile));
    GtkWidget *host_lbl = gtk_label_new (sub);
    g_free (sub);
    gtk_label_set_xalign (GTK_LABEL (host_lbl), 0);
    gtk_label_set_ellipsize (GTK_LABEL (host_lbl), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class (host_lbl, "dim-label");
    gtk_widget_add_css_class (host_lbl, "caption");
    gtk_box_append (GTK_BOX (text_box), host_lbl);
  }

  gtk_box_append (GTK_BOX (box), text_box);

  GtkWidget *auth_lbl = gtk_label_new (
    sbv_profile_get_auth_type (profile) == SBV_AUTH_KERBEROS ? "KRB" : "PWD");
  gtk_widget_add_css_class (auth_lbl, "caption");
  gtk_widget_add_css_class (auth_lbl, "dim-label");
  gtk_box_append (GTK_BOX (box), auth_lbl);
  if (sbv_profile_get_auth_type (profile) == SBV_AUTH_KERBEROS) {
    g_object_set_data (G_OBJECT (row), "sbv-krb-label", auth_lbl);
    g_object_set_data_full (G_OBJECT (row), "sbv-krb-realm",
        sbv_krb_realm_for_base_dn (sbv_profile_get_base_dn (profile)), g_free);
  }

  GtkWidget *edit_btn = gtk_button_new_from_icon_name ("document-edit-symbolic");
  gtk_widget_set_tooltip_text (edit_btn, "Edit connection");
  gtk_widget_add_css_class (edit_btn, "flat");
  gtk_widget_set_valign (edit_btn, GTK_ALIGN_CENTER);
  g_object_set_data_full (G_OBJECT (edit_btn), "sbv-profile",
                           g_object_ref (profile), g_object_unref);
  g_signal_connect (edit_btn, "clicked",
                    G_CALLBACK (on_edit_profile_clicked), self);
  gtk_box_append (GTK_BOX (box), edit_btn);

  gtk_list_box_row_set_child (GTK_LIST_BOX_ROW (row), box);

  GtkGesture *click = gtk_gesture_click_new ();
  gtk_gesture_single_set_button (GTK_GESTURE_SINGLE (click), GDK_BUTTON_SECONDARY);
  g_signal_connect (click, "pressed", G_CALLBACK (on_profile_right_click), self);
  gtk_widget_add_controller (row, GTK_EVENT_CONTROLLER (click));
  return row;
}

/* Sets a Kerberos profile's KRB tag from the default ticket cache: plain
 * with a valid ticket for the profile's realm, a warning otherwise. The
 * tooltip says which. */
static void
update_krb_tag (GtkWidget *label, const char *realm)
{
  char       *princ   = NULL;
  gint64      expires = 0;
  SbvKrbState state   = sbv_krb_ticket_state (realm, &princ, &expires);
  char       *when    = NULL;
  if (expires) {
    GDateTime *dt = g_date_time_new_from_unix_local (expires);
    when = dt ? g_date_time_format (dt, "%Y-%m-%d %H:%M") : NULL;
    if (dt) g_date_time_unref (dt);
  }

  char *tip = NULL;
  switch (state) {
    case SBV_KRB_OK:
      tip = g_strdup_printf ("Kerberos ticket for %s, valid until %s",
                             princ ? princ : "?", when ? when : "?");
      break;
    case SBV_KRB_EXPIRED:
      tip = g_strdup_printf ("The Kerberos ticket for %s expired at %s. Run kinit again.",
                             princ ? princ : "?", when ? when : "?");
      break;
    case SBV_KRB_OTHER_REALM:
      tip = g_strdup_printf ("The Kerberos ticket is for %s, not the %s realm. "
                             "Run kinit for an account in %s.",
                             princ ? princ : "?", realm, realm);
      break;
    case SBV_KRB_NONE:
    default:
      tip = realm
        ? g_strdup_printf ("No Kerberos ticket. Run kinit for an account in %s.", realm)
        : g_strdup ("No Kerberos ticket. Run kinit before connecting.");
      break;
  }
  gtk_widget_set_tooltip_text (label, tip);
  if (state == SBV_KRB_OK) {
    gtk_widget_remove_css_class (label, "warning");
    gtk_widget_add_css_class (label, "dim-label");
  } else {
    gtk_widget_remove_css_class (label, "dim-label");
    gtk_widget_add_css_class (label, "warning");
  }
  g_free (tip);
  g_free (when);
  g_free (princ);
}

/* Refreshes the KRB tag on every Kerberos profile row. */
static void
update_krb_tags (SbvWindow *self)
{
  GtkListBoxRow *row;
  for (int i = 0; (row = gtk_list_box_get_row_at_index (self->profiles_list, i)); i++) {
    GtkWidget *label = g_object_get_data (G_OBJECT (row), "sbv-krb-label");
    if (label)
      update_krb_tag (label, g_object_get_data (G_OBJECT (row), "sbv-krb-realm"));
  }
}

/* The window gained focus: the user may have run kinit meanwhile. */
static void
on_window_active (GObject *obj, GParamSpec *pspec, gpointer user_data)
{
  (void) pspec;
  (void) user_data;
  if (gtk_window_is_active (GTK_WINDOW (obj)))
    update_krb_tags (SBV_WINDOW (obj));
}

static void
rebuild_profiles_list (SbvWindow *self)
{
  /* Remove rows by index. The right-click menu is also a child of the
   * list, so looping on the first child would never finish. */
  GtkListBoxRow *row;
  while ((row = gtk_list_box_get_row_at_index (self->profiles_list, 0)) != NULL)
    gtk_list_box_remove (self->profiles_list, GTK_WIDGET (row));

  guint n = g_list_model_get_n_items (G_LIST_MODEL (self->profiles_store));
  for (guint i = 0; i < n; i++) {
    SbvProfile *p = g_list_model_get_item (G_LIST_MODEL (self->profiles_store), i);
    gtk_list_box_append (self->profiles_list,
                          make_profile_row (self, p, self->active_profile));
    g_object_unref (p);
  }
  update_krb_tags (self);
}

/* ── Kerberos connect callback ──────────────────────────────────────────── */

typedef struct {
  SbvWindow  *window;   /* unowned */
  SbvProfile *profile;  /* owned   */
} KrbConnCtx;

static void
on_krb_connect_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  KrbConnCtx    *ctx  = user_data;
  GError        *err  = NULL;

  gtk_spinner_stop (ctx->window->spinner);

  if (!sbv_connection_connect_finish (conn, result, &err)) {
    sbv_window_show_toast (ctx->window, err->message);
    g_error_free (err);
    g_object_unref (conn);
  } else {
    sbv_window_on_connected (ctx->window, conn, ctx->profile);
    g_object_unref (conn);
  }

  g_object_unref (ctx->profile);
  g_free (ctx);
}

/* ── Connect via profile ────────────────────────────────────────────────── */

static void
on_password_connected (SbvConnection *conn, gpointer user_data)
{
  SbvWindow *self = SBV_WINDOW (user_data);
  sbv_window_on_connected (self, conn, self->active_profile);
}

static void
connect_to_profile (SbvWindow *self, SbvProfile *profile)
{
  g_set_object (&self->active_profile, profile);

  if (sbv_profile_get_auth_type (profile) == SBV_AUTH_KERBEROS) {
    KrbConnCtx *ctx = g_new0 (KrbConnCtx, 1);
    ctx->window  = self;
    ctx->profile = g_object_ref (profile);

    gtk_spinner_start (self->spinner);
    SbvConnection *conn = sbv_connection_new ();
    sbv_connection_connect_profile_async (conn, profile, NULL,
                                           NULL, on_krb_connect_done, ctx);
  } else {
    sbv_password_dialog_show (GTK_WINDOW (self), profile,
                               on_password_connected, self);
  }
}

/* ── Signal handlers ────────────────────────────────────────────────────── */

/* Edit-dialog completion: refresh the sidebar so the (possibly renamed)
 * row reflects the new state, and if the active connection's profile was
 * the one edited, surface a toast that changes apply on next connect. */
static void
on_edit_saved (SbvConnection *conn, SbvProfile *saved, gpointer user_data)
{
  (void) conn;
  SbvWindow *self = SBV_WINDOW (user_data);

  rebuild_profiles_list (self);

  if (saved && self->active_profile) {
    const char *active = sbv_profile_get_name (self->active_profile);
    const char *edited = sbv_profile_get_name (saved);
    if (active && edited && g_str_equal (active, edited)) {
      sbv_window_show_toast (self,
        "Connection changes will apply on next connect.");
    }
  }
}

/* Opens the edit dialog for `profile`. */
static void
open_edit_dialog (SbvWindow *self, SbvProfile *profile)
{
  GtkWidget *dialog = sbv_edit_dialog_new (GTK_WINDOW (self),
                                             self->profiles_store,
                                             profile,
                                             on_edit_saved, self);
  gtk_window_present (GTK_WINDOW (dialog));
}

/* Pencil button on a profile row. */
static void
on_edit_profile_clicked (GtkButton *btn, gpointer user_data)
{
  SbvWindow  *self    = SBV_WINDOW (user_data);
  SbvProfile *profile = g_object_get_data (G_OBJECT (btn), "sbv-profile");
  if (profile) open_edit_dialog (self, profile);
}

/* ── Profile context menu and disconnect ────────────────────────────────── */

/* Says whether `profile` is the one the window is connected with. */
static gboolean
is_connected_profile (SbvWindow *self, SbvProfile *profile)
{
  if (!self->conn || !sbv_connection_is_connected (self->conn)) return FALSE;
  if (!self->active_profile || !profile) return FALSE;
  return g_strcmp0 (sbv_profile_get_name (profile),
                    sbv_profile_get_name (self->active_profile)) == 0;
}

/* Closes the connection and puts the window back to its welcome page.
 * The panels hold plain pointers to the connection, so the window keeps
 * its reference until the next connect replaces it. */
static void
disconnect (SbvWindow *self)
{
  if (!self->conn) return;
  sbv_connection_disconnect (self->conn);
  g_clear_object (&self->active_profile);

  gtk_window_set_title (GTK_WINDOW (self), "Sambervise");
  gtk_widget_set_visible (self->nav_separator,         FALSE);
  gtk_widget_set_visible (GTK_WIDGET (self->nav_list), FALSE);
  gtk_widget_set_visible (self->status_separator,      FALSE);
  gtk_widget_set_visible (self->status_bar,            FALSE);
  gtk_widget_action_set_enabled (GTK_WIDGET (self), "win.refresh", FALSE);
  gtk_stack_set_visible_child_name (self->content_stack, "welcome");
  rebuild_profiles_list (self);
  sbv_window_show_toast (self, "Disconnected");
}

/* "Connect" in the profile menu. */
static void
on_profile_connect_action (GtkWidget *widget, const char *name, GVariant *param)
{
  (void) name;
  (void) param;
  SbvWindow *self = SBV_WINDOW (widget);
  if (self->menu_profile) connect_to_profile (self, self->menu_profile);
}

/* "Disconnect" in the profile menu. */
static void
on_profile_disconnect_action (GtkWidget *widget, const char *name, GVariant *param)
{
  (void) name;
  (void) param;
  disconnect (SBV_WINDOW (widget));
}

/* "Edit…" in the profile menu. */
static void
on_profile_edit_action (GtkWidget *widget, const char *name, GVariant *param)
{
  (void) name;
  (void) param;
  SbvWindow *self = SBV_WINDOW (widget);
  if (self->menu_profile) open_edit_dialog (self, self->menu_profile);
}

/* Right-click on a profile row: show Connect or Disconnect, and Edit. */
static void
on_profile_right_click (GtkGestureClick *gesture, int n_press,
                        double x, double y, gpointer user_data)
{
  (void) n_press;
  SbvWindow  *self    = SBV_WINDOW (user_data);
  GtkWidget  *row     = gtk_event_controller_get_widget (GTK_EVENT_CONTROLLER (gesture));
  SbvProfile *profile = g_object_get_data (G_OBJECT (row), "sbv-profile");
  if (!profile) return;
  gtk_gesture_set_state (GTK_GESTURE (gesture), GTK_EVENT_SEQUENCE_CLAIMED);

  g_set_object (&self->menu_profile, profile);

  GMenu *menu = g_menu_new ();
  if (is_connected_profile (self, profile))
    g_menu_append (menu, "Disconnect", "win.profile-disconnect");
  else
    g_menu_append (menu, "Connect", "win.profile-connect");
  g_menu_append (menu, "Edit…", "win.profile-edit");
  gtk_popover_menu_set_menu_model (GTK_POPOVER_MENU (self->profile_menu),
                                   G_MENU_MODEL (menu));
  g_object_unref (menu);

  /* The menu lives on the list, so point at the click in list space. */
  double lx = x, ly = y;
  /* gtk_widget_compute_point needs GTK 4.12, newer than EL9 ships. */
  G_GNUC_BEGIN_IGNORE_DEPRECATIONS
  gtk_widget_translate_coordinates (row, GTK_WIDGET (self->profiles_list),
                                    x, y, &lx, &ly);
  G_GNUC_END_IGNORE_DEPRECATIONS
  GdkRectangle at = { (int) lx, (int) ly, 1, 1 };
  gtk_popover_set_pointing_to (GTK_POPOVER (self->profile_menu), &at);
  gtk_popover_popup (GTK_POPOVER (self->profile_menu));
}

static void
on_profile_row_activated (GtkListBox *lb, GtkListBoxRow *row, gpointer user_data)
{
  (void) lb;
  SbvWindow  *self    = SBV_WINDOW (user_data);
  SbvProfile *profile = g_object_get_data (G_OBJECT (row), "sbv-profile");
  if (profile)
    connect_to_profile (self, profile);
}

static void
on_nav_row_selected (GtkListBox *lb, GtkListBoxRow *row, gpointer user_data)
{
  (void) lb;
  SbvWindow *self = SBV_WINDOW (user_data);
  if (!row) return;

  if (row == self->nav_users_row)
    gtk_stack_set_visible_child_name (self->content_stack, "users");
  else if (row == self->nav_groups_row)
    gtk_stack_set_visible_child_name (self->content_stack, "groups");
  else if (row == self->nav_computers_row)
    gtk_stack_set_visible_child_name (self->content_stack, "computers");
  else if (row == self->nav_contacts_row)
    gtk_stack_set_visible_child_name (self->content_stack, "contacts");
  else if (row == self->nav_ous_row)
    gtk_stack_set_visible_child_name (self->content_stack, "ous");
  else if (row == self->nav_domain_row)
    gtk_stack_set_visible_child_name (self->content_stack, "domain");
  else if (row == self->nav_sites_row)
    gtk_stack_set_visible_child_name (self->content_stack, "sites");
  else if (row == self->nav_repl_row)
    gtk_stack_set_visible_child_name (self->content_stack, "repl");
  else if (row == self->nav_deleted_row) {
    /* Deletes on the other pages don't tell this one, so read it fresh. */
    if (self->conn) sbv_deleted_panel_load (self->deleted_panel, self->conn);
    gtk_stack_set_visible_child_name (self->content_stack, "deleted");
  }
  else if (row == self->nav_dns_row)
    gtk_stack_set_visible_child_name (self->content_stack, "dns");
  else if (row == self->nav_ldap_row)
    gtk_stack_set_visible_child_name (self->content_stack, "ldap");
}

static void
on_connected_from_dialog (SbvConnection *conn, SbvProfile *profile, gpointer user_data)
{
  SbvWindow *self = SBV_WINDOW (user_data);
  rebuild_profiles_list (self);
  sbv_window_on_connected (self, conn, profile);
}

static void
on_add_conn_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvWindow *self   = SBV_WINDOW (user_data);
  GtkWidget *dialog = sbv_connect_dialog_new (GTK_WINDOW (self),
                                               self->profiles_store,
                                               NULL,
                                               on_connected_from_dialog, self);
  gtk_window_present (GTK_WINDOW (dialog));
}

/* An OU was renamed, moved or deleted, so DNs held by the other panels
 * may be stale. Reload them all from the DC. */
static void
on_directory_changed (SbvOusPanel *panel, gpointer user_data)
{
  (void) panel;
  SbvWindow *self = SBV_WINDOW (user_data);
  if (!self->conn) return;
  sbv_users_panel_load     (self->users_panel,     self->conn);
  sbv_groups_panel_load    (self->groups_panel,    self->conn);
  sbv_computers_panel_load (self->computers_panel, self->conn);
  sbv_contacts_panel_load  (self->contacts_panel,  self->conn);
  sbv_ldap_panel_load      (self->ldap_panel,      self->conn);
}

/* An object was restored. It may be an OU, so the OUs page reloads too. */
static void
on_object_restored (SbvDeletedPanel *panel, gpointer user_data)
{
  (void) panel;
  SbvWindow *self = SBV_WINDOW (user_data);
  if (!self->conn) return;
  on_directory_changed (NULL, self);
  sbv_ous_panel_load (self->ous_panel, self->conn);
}

/* A user or computer joined or left a group, so the Groups panel's member
 * lists are stale. */
static void
on_account_membership_changed (GtkWidget *panel, gpointer user_data)
{
  (void) panel;
  SbvWindow *self = SBV_WINDOW (user_data);
  if (!self->conn) return;
  sbv_groups_panel_load (self->groups_panel, self->conn);
}

/* A group's members changed, or a group was deleted, so the Member Of
 * sections on users and computers are stale. */
static void
on_group_membership_changed (SbvGroupsPanel *panel, gpointer user_data)
{
  (void) panel;
  SbvWindow *self = SBV_WINDOW (user_data);
  if (!self->conn) return;
  sbv_users_panel_load     (self->users_panel,     self->conn);
  sbv_computers_panel_load (self->computers_panel, self->conn);
}

/* The domain policy changed, so password expiry and lockout status in
 * the Users panel may have too. */
static void
on_policy_changed (SbvDomainPanel *panel, gpointer user_data)
{
  (void) panel;
  SbvWindow *self = SBV_WINDOW (user_data);
  if (!self->conn) return;
  sbv_users_panel_load (self->users_panel, self->conn);
}

/* "win.refresh" (header button, F5, Ctrl+R): re-read every panel from the
 * DC. Each panel keeps its selection and drops unsaved edits. The Raw LDAP
 * panel re-reads the open entry and keeps its tree. */
static void
on_refresh_action (GtkWidget *widget, const char *action_name, GVariant *param)
{
  (void) action_name;
  (void) param;
  SbvWindow *self = SBV_WINDOW (widget);
  if (!self->conn) return;
  sbv_users_panel_load     (self->users_panel,     self->conn);
  sbv_groups_panel_load    (self->groups_panel,    self->conn);
  sbv_computers_panel_load (self->computers_panel, self->conn);
  sbv_contacts_panel_load  (self->contacts_panel,  self->conn);
  sbv_ous_panel_load       (self->ous_panel,       self->conn);
  sbv_domain_panel_load    (self->domain_panel,    self->conn);
  sbv_sites_panel_load     (self->sites_panel,     self->conn);
  sbv_repl_panel_load      (self->repl_panel,      self->conn);
  sbv_deleted_panel_load   (self->deleted_panel,   self->conn);
  sbv_dns_panel_load       (self->dns_panel,       self->conn);
  sbv_ldap_panel_refresh   (self->ldap_panel);
  sbv_idmap_hints_query_async (self->conn, self->active_profile, NULL,
                               on_status_idmap_loaded, self);
  sbv_window_show_toast (self, "Reloaded from the server");
}

/* ── Public API ─────────────────────────────────────────────────────────── */

void
sbv_window_show_toast (SbvWindow *self, const char *message)
{
  adw_toast_overlay_add_toast (self->toast_overlay, adw_toast_new (message));
}

void
sbv_window_on_connected (SbvWindow *self, SbvConnection *conn, SbvProfile *profile)
{
  g_set_object (&self->conn,           conn);
  g_set_object (&self->active_profile, profile);

  const char *host = sbv_connection_get_host (conn);
  char *title = g_strdup_printf ("Sambervise — %s", host ? host : "");
  gtk_window_set_title (GTK_WINDOW (self), title);
  g_free (title);

  gtk_widget_set_visible (self->nav_separator,       TRUE);
  gtk_widget_set_visible (GTK_WIDGET (self->nav_list), TRUE);

  rebuild_profiles_list (self);
  gtk_widget_action_set_enabled (GTK_WIDGET (self), "win.refresh", TRUE);

  gtk_stack_set_visible_child_name (self->content_stack, "users");
  gtk_list_box_select_row (self->nav_list, self->nav_users_row);

  sbv_users_panel_load     (self->users_panel,     conn);
  sbv_groups_panel_load    (self->groups_panel,    conn);
  sbv_computers_panel_load (self->computers_panel, conn);
  sbv_contacts_panel_load  (self->contacts_panel,  conn);
  sbv_ous_panel_load       (self->ous_panel,       conn);
  sbv_domain_panel_load    (self->domain_panel,    conn);
  sbv_sites_panel_load     (self->sites_panel,     conn);
  sbv_repl_panel_load      (self->repl_panel,      conn);
  sbv_deleted_panel_load   (self->deleted_panel,   conn);
  sbv_dns_panel_load       (self->dns_panel,       conn);
  sbv_ldap_panel_load      (self->ldap_panel,      conn);

  status_bar_update_identity (self);
  sbv_idmap_hints_query_async (conn, profile, NULL,
                                on_status_idmap_loaded, self);
}

/* ── GObject / template ─────────────────────────────────────────────────── */

static void
sbv_window_dispose (GObject *object)
{
  SbvWindow *self = SBV_WINDOW (object);
  g_clear_object (&self->profiles_store);
  g_clear_object (&self->conn);
  g_clear_object (&self->active_profile);
  g_clear_object (&self->menu_profile);
  g_clear_pointer (&self->profile_menu, gtk_widget_unparent);
  G_OBJECT_CLASS (sbv_window_parent_class)->dispose (object);
}

static void
sbv_window_class_init (SbvWindowClass *klass)
{
  G_OBJECT_CLASS (klass)->dispose = sbv_window_dispose;

  GtkWidgetClass *wc = GTK_WIDGET_CLASS (klass);
  gtk_widget_class_set_template_from_resource (wc,
    "/au/com/codefoundation/Sambervise/ui/window.ui");

  gtk_widget_class_bind_template_child (wc, SbvWindow, toast_overlay);
  gtk_widget_class_bind_template_child (wc, SbvWindow, content_stack);
  gtk_widget_class_bind_template_child (wc, SbvWindow, profiles_list);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_list);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_users_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_groups_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_computers_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_contacts_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_ous_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_domain_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_sites_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_repl_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_deleted_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_dns_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_ldap_row);
  gtk_widget_class_bind_template_child (wc, SbvWindow, nav_separator);
  gtk_widget_class_bind_template_child (wc, SbvWindow, add_conn_btn);
  gtk_widget_class_bind_template_child (wc, SbvWindow, spinner);
  gtk_widget_class_bind_template_child (wc, SbvWindow, status_separator);
  gtk_widget_class_bind_template_child (wc, SbvWindow, status_bar);
  gtk_widget_class_bind_template_child (wc, SbvWindow, status_server_label);
  gtk_widget_class_bind_template_child (wc, SbvWindow, status_principal_label);
  gtk_widget_class_bind_template_child (wc, SbvWindow, status_idmap_label);

  gtk_widget_class_install_action (wc, "win.refresh", NULL, on_refresh_action);
  gtk_widget_class_install_action (wc, "win.profile-connect", NULL,
                                   on_profile_connect_action);
  gtk_widget_class_install_action (wc, "win.profile-disconnect", NULL,
                                   on_profile_disconnect_action);
  gtk_widget_class_install_action (wc, "win.profile-edit", NULL,
                                   on_profile_edit_action);
  gtk_widget_class_add_binding_action (wc, GDK_KEY_F5, 0, "win.refresh", NULL);
  gtk_widget_class_add_binding_action (wc, GDK_KEY_r, GDK_CONTROL_MASK,
                                       "win.refresh", NULL);
}

static void
sbv_window_init (SbvWindow *self)
{
  gtk_widget_init_template (GTK_WIDGET (self));
  g_signal_connect (self, "notify::is-active", G_CALLBACK (on_window_active), NULL);
  /* Nothing to reload until a connection is made. */
  gtk_widget_action_set_enabled (GTK_WIDGET (self), "win.refresh", FALSE);

  self->users_panel     = SBV_USERS_PANEL     (sbv_users_panel_new ());
  self->groups_panel    = SBV_GROUPS_PANEL    (sbv_groups_panel_new ());
  self->computers_panel = SBV_COMPUTERS_PANEL (sbv_computers_panel_new ());
  self->contacts_panel  = SBV_CONTACTS_PANEL  (sbv_contacts_panel_new ());
  self->ous_panel       = SBV_OUS_PANEL       (sbv_ous_panel_new ());
  self->ldap_panel      = SBV_LDAP_PANEL      (sbv_ldap_panel_new ());
  self->domain_panel    = SBV_DOMAIN_PANEL    (sbv_domain_panel_new ());
  self->sites_panel     = SBV_SITES_PANEL     (sbv_sites_panel_new ());
  self->repl_panel      = SBV_REPL_PANEL      (sbv_repl_panel_new ());
  self->deleted_panel   = SBV_DELETED_PANEL   (sbv_deleted_panel_new ());
  self->dns_panel       = SBV_DNS_PANEL       (sbv_dns_panel_new ());

  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->users_panel),     "users");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->groups_panel),    "groups");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->computers_panel), "computers");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->contacts_panel),  "contacts");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->ous_panel),       "ous");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->domain_panel),    "domain");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->sites_panel),     "sites");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->repl_panel),      "repl");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->deleted_panel),   "deleted");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->dns_panel),       "dns");
  gtk_stack_add_named (self->content_stack, GTK_WIDGET (self->ldap_panel),      "ldap");

  self->profile_menu = gtk_popover_menu_new_from_model (NULL);
  gtk_popover_set_has_arrow (GTK_POPOVER (self->profile_menu), FALSE);
  gtk_widget_set_halign (self->profile_menu, GTK_ALIGN_START);
  gtk_widget_set_parent (self->profile_menu, GTK_WIDGET (self->profiles_list));

  g_signal_connect (self->add_conn_btn,  "clicked",
                    G_CALLBACK (on_add_conn_clicked), self);
  g_signal_connect (self->profiles_list, "row-activated",
                    G_CALLBACK (on_profile_row_activated), self);
  g_signal_connect (self->nav_list,      "row-selected",
                    G_CALLBACK (on_nav_row_selected), self);
  g_signal_connect (self->ous_panel,     "directory-changed",
                    G_CALLBACK (on_directory_changed), self);
  g_signal_connect (self->deleted_panel, "directory-changed",
                    G_CALLBACK (on_object_restored), self);
  g_signal_connect (self->users_panel,     "membership-changed",
                    G_CALLBACK (on_account_membership_changed), self);
  g_signal_connect (self->computers_panel, "membership-changed",
                    G_CALLBACK (on_account_membership_changed), self);
  g_signal_connect (self->groups_panel,    "membership-changed",
                    G_CALLBACK (on_group_membership_changed), self);
  g_signal_connect (self->domain_panel,    "policy-changed",
                    G_CALLBACK (on_policy_changed), self);
}

GtkWidget *
sbv_window_new (GtkApplication *app, GListStore *profiles_store)
{
  SbvWindow *self = g_object_new (SBV_TYPE_WINDOW, "application", app, NULL);
  self->profiles_store = g_object_ref (profiles_store);
  rebuild_profiles_list (self);
  return GTK_WIDGET (self);
}
