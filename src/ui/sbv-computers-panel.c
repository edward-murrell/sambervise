#include "sbv-computers-panel.h"
#include "../model/sbv-attr-format.h"
#include "sbv-message-dialog.h"
#include "sbv-move-dialog.h"
#include "sbv-security-dialog.h"
#include "sbv-member-of.h"
#include "sbv-bulk-ui.h"
#include "../backend/sbv-bulk.h"
#include "../backend/sbv-dn.h"
#include "sbv-create-computer-dialog.h"
#include "../backend/sbv-computers-backend.h"
#include "../model/sbv-computer.h"
#include "../model/sbv-search.h"

#include <adwaita.h>
#include <string.h>

struct _SbvComputersPanel {
  GtkBox         parent;

  /* ── List pane ── */
  GtkWidget     *outer_stack;    /* "loading" | "empty" | "split" */
  GtkWidget     *search_entry;
  GtkWidget     *add_btn;
  GtkWidget     *disabled_toggle;  /* show only disabled computers */
  GtkWidget     *inactive_toggle;  /* show only computers with no recent logon */
  GtkWidget     *nodns_toggle;     /* show only computers without an address record */
  GtkWidget     *days_spin;        /* days used by the Inactive toggle */
  GtkWidget     *activity_label;   /* last logon */
  GtkWidget     *dns_state_label;  /* whether dNSHostName resolves in AD DNS */
  GtkWidget     *list_box;
  GtkWidget     *spinner;

  /* ── Detail pane ── */
  GtkWidget     *detail_stack;   /* "none" | "detail" | "bulk" */

  /* Bulk page, shown when several computers are selected */
  GtkWidget     *bulk_page;      /* AdwStatusPage */
  GtkWidget     *bulk_buttons;
  GtkWidget     *bulk_spinner;
  GtkWidget     *bulk_selection; /* selected accounts, each removable */

  /* Identity (read-only) */
  GtkWidget     *dn_label;
  GtkWidget     *cn_label;
  GtkWidget     *sam_label;

  /* OS (read-only) */
  GtkWidget     *os_label;
  GtkWidget     *os_version_label;
  GtkWidget     *os_sp_label;

  /* Account (editable) */
  GtkWidget     *description_entry;
  GtkWidget     *dns_hostname_entry;
  GtkWidget     *enabled_check;
  GtkWidget     *save_btn;
  GtkWidget     *save_error;
  GtkWidget     *member_of;

  /* SPN editor */
  GtkWidget     *spn_warning_label;  /* shown when pwdLastSet == 0 */
  GtkWidget     *spn_list_box;       /* one row per current SPN */
  GtkWidget     *spn_empty_label;    /* shown when working_spns is empty */
  GtkWidget     *spn_new_entry;
  GtkWidget     *spn_add_btn;
  GtkWidget     *spn_save_btn;
  GtkWidget     *spn_save_error;
  GPtrArray     *working_spns;       /* (owned) char* entries; staged edits */

  /* Raw LDAP attributes (dynamic, rebuilt on selection) */
  GtkWidget     *raw_attrs_box;

  /* Paned split — position initialised on first map */
  GtkWidget     *paned;
  gboolean       paned_init;

  /* Delete */
  GtkWidget     *delete_btn;
  GtkWidget     *delete_error;

  /* State */
  SbvConnection *conn;              /* unowned */
  SbvComputer   *selected_computer; /* owned ref */
  char          *filter_text;
  /* When non-NULL the next reload re-selects the row whose DN matches
   * (used by the create flow to highlight the new entry). */
  char          *pending_select_dn;
  /* Lower-cased DNs to select after the next reload, set by bulk actions
   * so the same computers stay selected. Wins over pending_select_dn. */
  GHashTable    *reselect_dns;
};

G_DEFINE_TYPE (SbvComputersPanel, sbv_computers_panel, GTK_TYPE_BOX)

enum { SIGNAL_MEMBERSHIP_CHANGED, N_SIGNALS };
static guint signals[N_SIGNALS];

/* ── Forward declarations ───────────────────────────────────────────────── */
static void populate_raw_attrs      (GtkWidget *box, GHashTable *attrs, int label_width);
void        sbv_computers_panel_load (SbvComputersPanel *self, SbvConnection *conn);
static void rebuild_spn_rows         (SbvComputersPanel *self);
static void update_spn_editability   (SbvComputersPanel *self);

/* ── Row construction ───────────────────────────────────────────────────── */

static GtkWidget *
make_computer_row (SbvComputer *computer)
{
  GtkWidget *row = gtk_list_box_row_new ();
  g_object_set_data_full (G_OBJECT (row), "sbv-computer",
                           g_object_ref (computer), g_object_unref);

  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 12);
  gtk_widget_set_margin_top    (box, 8);
  gtk_widget_set_margin_bottom (box, 8);
  gtk_widget_set_margin_start  (box, 12);
  gtk_widget_set_margin_end    (box, 12);

  GtkWidget *icon = gtk_image_new_from_icon_name ("computer-symbolic");
  gtk_box_append (GTK_BOX (box), icon);

  GtkWidget *text_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 2);
  gtk_widget_set_hexpand (text_box, TRUE);

  /* Prefer cn (host name without trailing $) over sAMAccountName */
  const char *cn  = sbv_computer_get_cn (computer);
  const char *sam = sbv_computer_get_sam (computer);
  const char *dns = sbv_computer_get_dns_hostname (computer);

  GtkWidget *name_label = gtk_label_new (cn ? cn : (sam ? sam : ""));
  gtk_label_set_xalign (GTK_LABEL (name_label), 0);
  gtk_widget_add_css_class (name_label, "heading");
  gtk_box_append (GTK_BOX (text_box), name_label);

  if (dns && *dns) {
    GtkWidget *dns_label = gtk_label_new (dns);
    gtk_label_set_xalign (GTK_LABEL (dns_label), 0);
    gtk_widget_add_css_class (dns_label, "dim-label");
    gtk_box_append (GTK_BOX (text_box), dns_label);
  }

  gtk_box_append (GTK_BOX (box), text_box);

  gboolean   enabled = sbv_computer_get_enabled (computer);
  GtkWidget *status  = gtk_label_new (enabled ? "Enabled" : "Disabled");
  gtk_widget_add_css_class (status, enabled ? "success" : "error");
  gtk_box_append (GTK_BOX (box), status);

  gtk_list_box_row_set_child (GTK_LIST_BOX_ROW (row), box);
  return row;
}

/* ── Filter ─────────────────────────────────────────────────────────────── */

/* Shows a row when it matches the search text and every active toggle. */
static void refresh_bulk_count (SbvComputersPanel *self);

static gboolean
filter_func (GtkListBoxRow *row, gpointer user_data)
{
  SbvComputersPanel *self     = SBV_COMPUTERS_PANEL (user_data);
  SbvComputer       *computer = g_object_get_data (G_OBJECT (row), "sbv-computer");
  if (!computer) return TRUE;

  if (gtk_toggle_button_get_active (GTK_TOGGLE_BUTTON (self->disabled_toggle))
      && sbv_computer_get_enabled (computer))
    return FALSE;
  if (gtk_toggle_button_get_active (GTK_TOGGLE_BUTTON (self->inactive_toggle))) {
    guint days = (guint) gtk_spin_button_get_value_as_int (GTK_SPIN_BUTTON (self->days_spin));
    if (!sbv_search_inactive (sbv_computer_get_last_logon (computer),
                              sbv_computer_get_created (computer),
                              sbv_filetime_now (), days))
      return FALSE;
  }
  if (gtk_toggle_button_get_active (GTK_TOGGLE_BUTTON (self->nodns_toggle))
      && sbv_computer_get_dns_registered (computer) != 0)
    return FALSE;

  const char *fields[] = {
    sbv_computer_get_cn (computer),
    sbv_computer_get_sam (computer),
    sbv_computer_get_dns_hostname (computer),
    sbv_computer_get_description (computer),
    sbv_computer_get_os (computer),
  };
  return sbv_search_matches (self->filter_text, fields, G_N_ELEMENTS (fields));
}

/* Re-runs the list filter when the search entry changes. */
static void
on_search_changed (GtkSearchEntry *entry, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  g_free (self->filter_text);
  self->filter_text = sbv_search_fold (gtk_editable_get_text (GTK_EDITABLE (entry)));
  gtk_list_box_invalidate_filter (GTK_LIST_BOX (self->list_box));
  refresh_bulk_count (self);
}

/* Re-runs the list filter when a filter toggle changes. */
static void
on_filter_toggled (GtkToggleButton *button, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  (void) button;
  gtk_list_box_invalidate_filter (GTK_LIST_BOX (self->list_box));
  refresh_bulk_count (self);
}

/* Re-runs the list filter when the day count changes. */
static void
on_days_changed (GtkSpinButton *spin, gpointer user_data)
{
  (void) spin;
  on_filter_toggled (NULL, user_data);
}

/* Makes one filter toggle and adds it to `bar`. */
static GtkWidget *
add_filter_toggle (SbvComputersPanel *self, GtkWidget *bar,
                   const char *label, const char *tooltip)
{
  GtkWidget *toggle = gtk_toggle_button_new_with_label (label);
  gtk_widget_set_tooltip_text (toggle, tooltip);
  g_signal_connect (toggle, "toggled", G_CALLBACK (on_filter_toggled), self);
  gtk_box_append (GTK_BOX (bar), toggle);
  return toggle;
}

/* Formats a FILETIME as local "YYYY-MM-DD HH:MM". Caller frees. */
static char *
format_filetime (gint64 ft)
{
  GDateTime *dt = g_date_time_new_from_unix_local (ft / 10000000LL - 11644473600LL);
  if (!dt) return g_strdup ("?");
  char *s = g_date_time_format (dt, "%Y-%m-%d %H:%M");
  g_date_time_unref (dt);
  return s;
}

/* Fills the Last logon and DNS lines for `computer`. */
static void
update_activity (SbvComputersPanel *self, SbvComputer *computer)
{
  gint64 logon = sbv_computer_get_last_logon (computer);
  char  *l     = logon > 0 ? format_filetime (logon) : g_strdup ("never");
  gtk_label_set_text (GTK_LABEL (self->activity_label), l);
  g_free (l);

  const char *host  = sbv_computer_get_dns_hostname (computer);
  gint        state = sbv_computer_get_dns_registered (computer);
  const char *text  = !host || !*host ? "No DNS host name set"
                    : state == 1      ? "Has an address record"
                    : state == 0      ? "No A or AAAA record in AD DNS"
                                      : "Not checked";
  gtk_label_set_text (GTK_LABEL (self->dns_state_label), text);
  if (state == 0) gtk_widget_add_css_class (self->dns_state_label, "warning");
  else            gtk_widget_remove_css_class (self->dns_state_label, "warning");
}

/* ── Load computer into detail form ─────────────────────────────────────── */

static void
load_computer_into_detail (SbvComputersPanel *self, SbvComputer *computer)
{
  g_set_object (&self->selected_computer, computer);

  gtk_label_set_text (GTK_LABEL (self->dn_label),
                      sbv_computer_get_dn (computer) ?: "");
  gtk_label_set_text (GTK_LABEL (self->cn_label),
                      sbv_computer_get_cn (computer) ?: "");
  gtk_label_set_text (GTK_LABEL (self->sam_label),
                      sbv_computer_get_sam (computer) ?: "");

  gtk_label_set_text (GTK_LABEL (self->os_label),
                      sbv_computer_get_os (computer) ?: "\xe2\x80\x94");
  gtk_label_set_text (GTK_LABEL (self->os_version_label),
                      sbv_computer_get_os_version (computer) ?: "\xe2\x80\x94");
  gtk_label_set_text (GTK_LABEL (self->os_sp_label),
                      sbv_computer_get_os_service_pack (computer) ?: "\xe2\x80\x94");

  gtk_editable_set_text (GTK_EDITABLE (self->description_entry),
                         sbv_computer_get_description (computer) ?: "");
  gtk_editable_set_text (GTK_EDITABLE (self->dns_hostname_entry),
                         sbv_computer_get_dns_hostname (computer) ?: "");
  gtk_check_button_set_active (GTK_CHECK_BUTTON (self->enabled_check),
                                sbv_computer_get_enabled (computer));
  update_activity (self, computer);

  /* SPNs — copy current values into the working list */
  if (self->working_spns)
    g_ptr_array_set_size (self->working_spns, 0);
  else
    self->working_spns = g_ptr_array_new_with_free_func (g_free);

  guint n_spn = sbv_computer_get_spn_count (computer);
  if (n_spn > 0) {
    const char * const *spns = sbv_computer_get_spn (computer);
    for (guint i = 0; spns && spns[i]; i++)
      g_ptr_array_add (self->working_spns, g_strdup (spns[i]));
  }
  rebuild_spn_rows (self);
  update_spn_editability (self);
  gtk_editable_set_text (GTK_EDITABLE (self->spn_new_entry), "");
  gtk_label_set_text (GTK_LABEL (self->spn_save_error), "");
  gtk_widget_set_visible (self->spn_save_error, FALSE);
  gtk_widget_set_sensitive (self->spn_save_btn, FALSE);

  /* Raw LDAP attributes */
  populate_raw_attrs (self->raw_attrs_box,
                      sbv_computer_get_ldap_attrs (computer), 140);

  gtk_label_set_text (GTK_LABEL (self->save_error), "");
  gtk_widget_set_visible (self->save_error, FALSE);
  if (self->delete_error) {
    gtk_label_set_text (GTK_LABEL (self->delete_error), "");
    gtk_widget_set_visible (self->delete_error, FALSE);
  }

  sbv_member_of_set (SBV_MEMBER_OF (self->member_of), self->conn,
                     sbv_computer_get_dn (computer),
                     sbv_computer_get_member_of (computer),
                     sbv_computer_get_primary_group_id (computer));

  gtk_stack_set_visible_child_name (GTK_STACK (self->detail_stack), "detail");
}

/* ── Row activated ──────────────────────────────────────────────────────── */

/* Returns the selected computers that the filter currently shows, in
 * list order, as owned refs. Bulk actions must not touch hidden rows. */
static GPtrArray *
selected_computers (SbvComputersPanel *self)
{
  GPtrArray *out  = g_ptr_array_new_with_free_func (g_object_unref);
  GList     *rows = gtk_list_box_get_selected_rows (GTK_LIST_BOX (self->list_box));
  for (GList *l = rows; l; l = l->next) {
    GtkWidget   *row = l->data;
    SbvComputer *c   = g_object_get_data (G_OBJECT (row), "sbv-computer");
    if (c && gtk_widget_get_child_visible (row))
      g_ptr_array_add (out, g_object_ref (c));
  }
  g_list_free (rows);
  return out;
}

/* Label for a computer row in the bulk page's selection list. */
static char *
computer_row_name (GtkListBoxRow *row)
{
  SbvComputer *c    = g_object_get_data (G_OBJECT (row), "sbv-computer");
  const char  *name = c ? sbv_computer_get_cn (c) : NULL;
  if (c && (!name || !*name)) name = sbv_computer_get_sam (c);
  return g_strdup (name ? name : "?");
}

/* Shows the detail form for one computer, the bulk page for several, or
 * the empty page for none. */
static void
on_selection_changed (GtkListBox *lb, gpointer user_data)
{
  (void) lb;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  GPtrArray         *sel  = selected_computers (self);

  if (sel->len == 0) {
    gtk_stack_set_visible_child_name (GTK_STACK (self->detail_stack), "none");
  } else if (sel->len == 1) {
    load_computer_into_detail (self, g_ptr_array_index (sel, 0));
  } else {
    char *title = g_strdup_printf ("%u Computers Selected", sel->len);
    adw_status_page_set_title (ADW_STATUS_PAGE (self->bulk_page), title);
    g_free (title);
    sbv_bulk_ui_selection_update (self->bulk_selection, computer_row_name);
    gtk_stack_set_visible_child_name (GTK_STACK (self->detail_stack), "bulk");
  }
  g_ptr_array_unref (sel);
}

/* Keeps the bulk page's count in step with the filter. Leaves the detail
 * form alone so a filter change can't discard unsaved edits. */
static void
refresh_bulk_count (SbvComputersPanel *self)
{
  const char *page = gtk_stack_get_visible_child_name (GTK_STACK (self->detail_stack));
  if (g_strcmp0 (page, "bulk") == 0)
    on_selection_changed (NULL, self);
}

/* ── Save attributes ────────────────────────────────────────────────────── */

typedef struct {
  SbvComputersPanel *panel;
  gboolean           need_enabled_change;
  gboolean           new_enabled;
} SaveCtx;

static void
on_set_enabled_after_save (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SaveCtx           *ctx  = user_data;
  SbvComputersPanel *self = ctx->panel;
  SbvConnection     *conn = SBV_CONNECTION (source);
  GError            *err  = NULL;

  gtk_widget_set_sensitive (self->save_btn, TRUE);

  if (!sbv_computers_set_enabled_finish (conn, result, &err)) {
    gtk_label_set_text (GTK_LABEL (self->save_error), err->message);
    gtk_widget_set_visible (self->save_error, TRUE);
    g_error_free (err);
  } else {
    if (self->selected_computer)
      sbv_computer_set_enabled (self->selected_computer, ctx->new_enabled);
    sbv_computers_panel_load (self, conn);
  }
  g_free (ctx);
}

static void
on_update_attrs_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SaveCtx           *ctx  = user_data;
  SbvComputersPanel *self = ctx->panel;
  SbvConnection     *conn = SBV_CONNECTION (source);
  GError            *err  = NULL;

  if (!sbv_computers_update_attrs_finish (conn, result, &err)) {
    gtk_widget_set_sensitive (self->save_btn, TRUE);
    gtk_label_set_text (GTK_LABEL (self->save_error), err->message);
    gtk_widget_set_visible (self->save_error, TRUE);
    g_error_free (err);
    g_free (ctx);
    return;
  }

  if (self->selected_computer) {
    sbv_computer_set_description (self->selected_computer,
      gtk_editable_get_text (GTK_EDITABLE (self->description_entry)));
    sbv_computer_set_dns_hostname (self->selected_computer,
      gtk_editable_get_text (GTK_EDITABLE (self->dns_hostname_entry)));
  }

  if (ctx->need_enabled_change) {
    sbv_computers_set_enabled_async (conn, self->selected_computer, ctx->new_enabled,
                                      NULL, on_set_enabled_after_save, ctx);
  } else {
    gtk_widget_set_sensitive (self->save_btn, TRUE);
    sbv_computers_panel_load (self, conn);
    g_free (ctx);
  }
}

static void
on_save_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (!self->selected_computer || !self->conn) return;

  gtk_widget_set_visible (self->save_error, FALSE);
  gtk_widget_set_sensitive (self->save_btn, FALSE);

  const char *desc = gtk_editable_get_text (GTK_EDITABLE (self->description_entry));
  const char *dns  = gtk_editable_get_text (GTK_EDITABLE (self->dns_hostname_entry));

  gboolean new_enabled = gtk_check_button_get_active (
    GTK_CHECK_BUTTON (self->enabled_check));
  gboolean enabled_changed =
    (new_enabled != sbv_computer_get_enabled (self->selected_computer));

  SaveCtx *ctx = g_new0 (SaveCtx, 1);
  ctx->panel               = self;
  ctx->need_enabled_change = enabled_changed;
  ctx->new_enabled         = new_enabled;

  sbv_computers_update_attrs_async (self->conn, self->selected_computer,
                                     desc, dns,
                                     NULL, on_update_attrs_done, ctx);
}

/* ── Create / Delete ────────────────────────────────────────────────────── */

/* Called when the create-computer dialog finishes successfully. Records the
 * new DN so the upcoming reload auto-selects that row. */
static void
on_computer_created (SbvConnection *conn, const char *new_dn, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  g_free (self->pending_select_dn);
  self->pending_select_dn = g_strdup (new_dn);
  sbv_computers_panel_load (self, conn);
}

/* Toolbar "+" button: opens the create-computer dialog. */
static void
on_add_computer_btn_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (!self->conn) return;

  GtkWidget *parent = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  sbv_create_computer_dialog_show (parent ? GTK_WINDOW (parent) : NULL,
                                    self->conn, on_computer_created, self);
}

/* Async-completion callback for the computer delete operation. */
static void
on_computer_delete_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  SbvConnection     *conn = SBV_CONNECTION (source);
  GError            *err  = NULL;

  gtk_widget_set_sensitive (self->delete_btn, TRUE);

  if (!sbv_computers_delete_finish (conn, result, &err)) {
    gtk_label_set_text (GTK_LABEL (self->delete_error), err->message);
    gtk_widget_set_visible (self->delete_error, TRUE);
    g_error_free (err);
    return;
  }

  /* Drop stale selection so the reload doesn't re-pick a deleted entry. */
  g_clear_object (&self->selected_computer);
  sbv_computers_panel_load (self, conn);
}

/* Type-to-confirm dialog state. */
typedef struct {
  SbvComputersPanel *panel;
  GtkWindow         *dialog;
  GtkWidget         *entry;
  GtkWidget         *delete_btn;
  char              *expected_sam;
} ConfirmDelComputerCtx;

/* Frees the per-dialog context. */
static void
confirm_del_computer_ctx_free (ConfirmDelComputerCtx *ctx)
{
  g_free (ctx->expected_sam);
  g_free (ctx);
}

/* Enables the destructive button only when the typed text matches the
 * target computer's sAMAccountName (including the trailing $). */
static void
on_confirm_computer_entry_changed (GtkEditable *editable, gpointer user_data)
{
  ConfirmDelComputerCtx *ctx   = user_data;
  const char            *typed = gtk_editable_get_text (editable);
  gtk_widget_set_sensitive (ctx->delete_btn,
                             g_str_equal (typed, ctx->expected_sam));
}

/* Confirm-button handler: dispatches the delete and closes the dialog. */
static void
on_confirm_computer_delete_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  ConfirmDelComputerCtx *ctx  = user_data;
  SbvComputersPanel     *self = ctx->panel;
  if (!self->conn || !self->selected_computer) {
    gtk_window_destroy (ctx->dialog);
    return;
  }

  gtk_widget_set_visible (self->delete_error, FALSE);
  gtk_widget_set_sensitive (self->delete_btn, FALSE);

  sbv_computers_delete_async (self->conn, self->selected_computer,
                               NULL, on_computer_delete_done, self);
  gtk_window_destroy (ctx->dialog);
}

/* Builds and presents the type-to-confirm modal. */
static void
show_computer_delete_confirm (SbvComputersPanel *self)
{
  if (!self->selected_computer) return;
  const char *sam = sbv_computer_get_sam (self->selected_computer);
  if (!sam || !*sam) return;

  ConfirmDelComputerCtx *ctx = g_new0 (ConfirmDelComputerCtx, 1);
  ctx->panel        = self;
  ctx->expected_sam = g_strdup (sam);

  GtkWidget *win = gtk_window_new ();
  gtk_window_set_title (GTK_WINDOW (win), "Delete Computer");
  gtk_window_set_modal (GTK_WINDOW (win), TRUE);
  gtk_window_set_default_size (GTK_WINDOW (win), 440, 220);
  GtkWidget *parent = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  if (parent)
    gtk_window_set_transient_for (GTK_WINDOW (win), GTK_WINDOW (parent));
  ctx->dialog = GTK_WINDOW (win);

  GtkWidget *vbox = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);

  GtkWidget *header = adw_header_bar_new ();
  adw_header_bar_set_show_end_title_buttons (ADW_HEADER_BAR (header), FALSE);

  GtkWidget *cancel_btn = gtk_button_new_with_label ("Cancel");
  adw_header_bar_pack_start (ADW_HEADER_BAR (header), cancel_btn);
  g_signal_connect_swapped (cancel_btn, "clicked",
                             G_CALLBACK (gtk_window_destroy), win);

  ctx->delete_btn = gtk_button_new_with_label ("Delete");
  gtk_widget_add_css_class (ctx->delete_btn, "destructive-action");
  gtk_widget_set_sensitive (ctx->delete_btn, FALSE);
  adw_header_bar_pack_end (ADW_HEADER_BAR (header), ctx->delete_btn);
  g_signal_connect (ctx->delete_btn, "clicked",
                    G_CALLBACK (on_confirm_computer_delete_clicked), ctx);

  gtk_box_append (GTK_BOX (vbox), header);

  GtkWidget *body = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
  gtk_widget_set_margin_top    (body, 16);
  gtk_widget_set_margin_bottom (body, 16);
  gtk_widget_set_margin_start  (body, 20);
  gtk_widget_set_margin_end    (body, 20);

  char *warn_text = g_strdup_printf (
    "Permanently delete computer <b>%s</b>?\n"
    "This cannot be undone. The workstation will lose its trust "
    "relationship with the domain.", sam);
  GtkWidget *warn = gtk_label_new (NULL);
  gtk_label_set_markup (GTK_LABEL (warn), warn_text);
  gtk_label_set_xalign (GTK_LABEL (warn), 0);
  gtk_label_set_wrap   (GTK_LABEL (warn), TRUE);
  g_free (warn_text);
  gtk_box_append (GTK_BOX (body), warn);

  char *prompt_text = g_strdup_printf (
    "Type the account name (<tt>%s</tt>) to confirm:", sam);
  GtkWidget *prompt = gtk_label_new (NULL);
  gtk_label_set_markup (GTK_LABEL (prompt), prompt_text);
  gtk_label_set_xalign (GTK_LABEL (prompt), 0);
  gtk_widget_add_css_class (prompt, "dim-label");
  gtk_widget_set_margin_top (prompt, 4);
  g_free (prompt_text);
  gtk_box_append (GTK_BOX (body), prompt);

  ctx->entry = gtk_entry_new ();
  gtk_widget_add_css_class (ctx->entry, "monospace");
  g_signal_connect (ctx->entry, "changed",
                    G_CALLBACK (on_confirm_computer_entry_changed), ctx);
  gtk_box_append (GTK_BOX (body), ctx->entry);

  gtk_box_append (GTK_BOX (vbox), body);

  gtk_window_set_child (GTK_WINDOW (win), vbox);
  g_signal_connect_swapped (win, "destroy",
                             G_CALLBACK (confirm_del_computer_ctx_free), ctx);
  gtk_window_present (GTK_WINDOW (win));
  gtk_widget_grab_focus (ctx->entry);
}

/* Detail-pane "Delete" button: routes to the type-to-confirm dialog. */
static void
on_delete_computer_btn_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  show_computer_delete_confirm (SBV_COMPUTERS_PANEL (user_data));
}

/* ── SPN editor ─────────────────────────────────────────────────────────── */

/* Returns TRUE if the selected computer's pwdLastSet is 0, meaning the
 * account has no key material yet (created but never joined). SPNs added
 * to such accounts are non-functional, so we lock the editor. */
static gboolean
selected_is_uninitialized (SbvComputersPanel *self)
{
  if (!self->selected_computer) return FALSE;
  return sbv_computer_get_pwd_last_set (self->selected_computer) == 0;
}

/* Toggles SPN editor controls based on whether the selected account has
 * been initialized. Also flips the warning label. */
static void
update_spn_editability (SbvComputersPanel *self)
{
  gboolean uninit = selected_is_uninitialized (self);
  gtk_widget_set_visible (self->spn_warning_label, uninit);

  gboolean editable = !uninit && self->selected_computer != NULL;
  gtk_widget_set_sensitive (self->spn_new_entry, editable);
  gtk_widget_set_sensitive (self->spn_add_btn,   editable);
  /* Per-row remove buttons live in spn_list_box; mark each row sensitive
   * to match. The save button is enabled separately when the working list
   * actually differs from the loaded values. */
  for (GtkWidget *row = gtk_widget_get_first_child (self->spn_list_box);
       row != NULL;
       row = gtk_widget_get_next_sibling (row))
    gtk_widget_set_sensitive (row, editable);
}

/* Marks the save button sensitive whenever the working SPN list differs
 * from the loaded computer's SPN values (set membership compare — order
 * doesn't matter for AD). */
static void
update_spn_dirty (SbvComputersPanel *self)
{
  if (!self->selected_computer) {
    gtk_widget_set_sensitive (self->spn_save_btn, FALSE);
    return;
  }

  const char * const *current = sbv_computer_get_spn (self->selected_computer);
  guint n_current = sbv_computer_get_spn_count (self->selected_computer);
  guint n_working = self->working_spns ? self->working_spns->len : 0;

  gboolean dirty = (n_current != n_working);
  if (!dirty) {
    /* Same length — check that every working entry is present in current. */
    for (guint i = 0; i < n_working && !dirty; i++) {
      const char *w = g_ptr_array_index (self->working_spns, i);
      gboolean found = FALSE;
      for (guint j = 0; j < n_current; j++) {
        if (g_strcmp0 (w, current[j]) == 0) { found = TRUE; break; }
      }
      if (!found) dirty = TRUE;
    }
  }

  gtk_widget_set_sensitive (self->spn_save_btn,
                             dirty && !selected_is_uninitialized (self));
}

/* "Remove" button on an SPN row: drops that entry from the working list
 * and rebuilds the rows. */
static void
on_spn_remove_clicked (GtkButton *btn, gpointer user_data)
{
  SbvComputersPanel *self  = SBV_COMPUTERS_PANEL (user_data);
  const char        *value = g_object_get_data (G_OBJECT (btn), "spn-value");
  if (!value || !self->working_spns) return;

  for (guint i = 0; i < self->working_spns->len; i++) {
    if (g_strcmp0 (g_ptr_array_index (self->working_spns, i), value) == 0) {
      g_ptr_array_remove_index (self->working_spns, i);
      break;
    }
  }
  rebuild_spn_rows (self);
  update_spn_dirty (self);
}

/* Build a single SPN row: monospace value on the left, flat trash button
 * on the right. */
static GtkWidget *
make_spn_row (SbvComputersPanel *self, const char *value)
{
  GtkWidget *row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_widget_set_margin_top    (row, 2);
  gtk_widget_set_margin_bottom (row, 2);

  GtkWidget *lbl = gtk_label_new (value);
  gtk_label_set_xalign (GTK_LABEL (lbl), 0);
  gtk_label_set_selectable (GTK_LABEL (lbl), TRUE);
  gtk_label_set_ellipsize (GTK_LABEL (lbl), PANGO_ELLIPSIZE_END);
  gtk_widget_add_css_class (lbl, "monospace");
  gtk_widget_set_hexpand (lbl, TRUE);
  gtk_box_append (GTK_BOX (row), lbl);

  GtkWidget *btn = gtk_button_new_from_icon_name ("user-trash-symbolic");
  gtk_widget_add_css_class (btn, "flat");
  gtk_widget_set_tooltip_text (btn, "Remove SPN");
  g_object_set_data_full (G_OBJECT (btn), "spn-value",
                           g_strdup (value), g_free);
  g_signal_connect (btn, "clicked", G_CALLBACK (on_spn_remove_clicked), self);
  gtk_box_append (GTK_BOX (row), btn);

  return row;
}

/* Rebuilds all SPN rows from working_spns. Called on selection change and
 * after every add/remove. Keeps display sorted alphabetically. */
static void
rebuild_spn_rows (SbvComputersPanel *self)
{
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (self->spn_list_box)) != NULL)
    gtk_box_remove (GTK_BOX (self->spn_list_box), child);

  guint n = self->working_spns ? self->working_spns->len : 0;
  gtk_widget_set_visible (self->spn_empty_label, n == 0);
  if (n == 0) return;

  /* Sort a copy by case-insensitive collate for stable display. */
  GPtrArray *sorted = g_ptr_array_new ();
  for (guint i = 0; i < n; i++)
    g_ptr_array_add (sorted, g_ptr_array_index (self->working_spns, i));
  g_ptr_array_sort (sorted, (GCompareFunc) g_ascii_strcasecmp);

  for (guint i = 0; i < sorted->len; i++) {
    const char *spn = g_ptr_array_index (sorted, i);
    gtk_box_append (GTK_BOX (self->spn_list_box), make_spn_row (self, spn));
  }
  g_ptr_array_free (sorted, TRUE);
}

/* "Add" button / Enter on the new-SPN entry: validates the input and
 * appends to the working list. Validation is intentionally lenient — we
 * just require a `service/host` shape and reject duplicates. */
static void
on_spn_add_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self  = SBV_COMPUTERS_PANEL (user_data);
  const char        *typed = gtk_editable_get_text (GTK_EDITABLE (self->spn_new_entry));
  if (!self->selected_computer || selected_is_uninitialized (self)) return;

  gtk_widget_set_visible (self->spn_save_error, FALSE);

  if (!typed || !*typed) return;

  const char *slash = strchr (typed, '/');
  if (!slash || slash == typed || !*(slash + 1)) {
    gtk_label_set_text (GTK_LABEL (self->spn_save_error),
                        "SPN must be of the form service/host (e.g. HOST/pc.example.com).");
    gtk_widget_set_visible (self->spn_save_error, TRUE);
    return;
  }

  if (!self->working_spns)
    self->working_spns = g_ptr_array_new_with_free_func (g_free);

  for (guint i = 0; i < self->working_spns->len; i++) {
    if (g_ascii_strcasecmp (g_ptr_array_index (self->working_spns, i), typed) == 0) {
      gtk_label_set_text (GTK_LABEL (self->spn_save_error),
                          "That SPN is already in the list.");
      gtk_widget_set_visible (self->spn_save_error, TRUE);
      return;
    }
  }

  g_ptr_array_add (self->working_spns, g_strdup (typed));
  gtk_editable_set_text (GTK_EDITABLE (self->spn_new_entry), "");
  rebuild_spn_rows (self);
  update_spn_dirty (self);
}

/* Activate (Enter) on the new-SPN entry mirrors the Add button. */
static void
on_spn_entry_activate (GtkEntry *entry, gpointer user_data)
{
  (void) entry;
  on_spn_add_clicked (NULL, user_data);
}

/* Async-completion: SPN write returned. On success we refresh the list so
 * the model reflects what's now on the DC. */
static void
on_spn_save_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  SbvConnection     *conn = SBV_CONNECTION (source);
  GError            *err  = NULL;

  if (!sbv_computers_set_spn_finish (conn, result, &err)) {
    gtk_label_set_text (GTK_LABEL (self->spn_save_error), err->message);
    gtk_widget_set_visible (self->spn_save_error, TRUE);
    g_error_free (err);
    gtk_widget_set_sensitive (self->spn_save_btn, TRUE);
    return;
  }

  sbv_computers_panel_load (self, conn);
}

/* "Save SPNs" button: builds a NULL-terminated GStrv from the working
 * list and dispatches the LDAP modify. */
static void
on_spn_save_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (!self->conn || !self->selected_computer) return;
  if (selected_is_uninitialized (self)) return;

  guint n = self->working_spns ? self->working_spns->len : 0;
  char **spns = g_new0 (char *, n + 1);
  for (guint i = 0; i < n; i++)
    spns[i] = g_strdup (g_ptr_array_index (self->working_spns, i));

  gtk_widget_set_visible (self->spn_save_error, FALSE);
  gtk_widget_set_sensitive (self->spn_save_btn, FALSE);

  sbv_computers_set_spn_async (self->conn, self->selected_computer,
                                (const char * const *) spns,
                                NULL, on_spn_save_done, self);
  g_strfreev (spns);
}

/* ── Load callback ──────────────────────────────────────────────────────── */

static void
on_computers_loaded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  GError            *err  = NULL;

  GListStore *store = sbv_computers_list_finish (SBV_CONNECTION (source),
                                                  result, &err);
  if (!store) {
    g_warning ("Failed to load computers: %s", err->message);
    g_error_free (err);
    gtk_stack_set_visible_child_name (GTK_STACK (self->outer_stack), "empty");
    return;
  }

  /* Decide what to re-select. pending_select_dn (set by the create flow)
   * wins, matched by full DN; otherwise fall back to selected_computer's
   * sam which preserves selection across normal save reloads. */
  char       *target_dn  = NULL;
  char       *target_sam = NULL;
  GHashTable *want       = self->reselect_dns;   /* takes ownership */
  self->reselect_dns = NULL;
  if (want) {
    g_clear_pointer (&self->pending_select_dn, g_free);
  } else if (self->pending_select_dn) {
    target_dn = self->pending_select_dn;        /* takes ownership */
    self->pending_select_dn = NULL;
  } else if (self->selected_computer) {
    target_sam = g_strdup (sbv_computer_get_sam (self->selected_computer));
  }

  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (self->list_box)) != NULL)
    gtk_list_box_remove (GTK_LIST_BOX (self->list_box), child);

  g_list_store_sort (store, sbv_computer_compare_by_name, NULL);
  guint n = g_list_model_get_n_items (G_LIST_MODEL (store));
  GtkListBoxRow *reselect = NULL;
  GPtrArray     *many     = g_ptr_array_new ();

  for (guint i = 0; i < n; i++) {
    SbvComputer *computer = g_list_model_get_item (G_LIST_MODEL (store), i);
    GtkWidget   *row      = make_computer_row (computer);
    gtk_list_box_append (GTK_LIST_BOX (self->list_box), row);
    if (want) {
      char *key = g_ascii_strdown (sbv_computer_get_dn (computer) ?: "", -1);
      if (g_hash_table_contains (want, key)) g_ptr_array_add (many, row);
      g_free (key);
    } else if (!reselect) {
      if (target_dn && g_str_equal (sbv_computer_get_dn (computer) ?: "", target_dn))
        reselect = GTK_LIST_BOX_ROW (row);
      else if (target_sam && g_str_equal (sbv_computer_get_sam (computer) ?: "", target_sam))
        reselect = GTK_LIST_BOX_ROW (row);
    }
    g_object_unref (computer);
  }

  g_object_unref (store);
  g_free (target_dn);
  g_free (target_sam);

  gtk_stack_set_visible_child_name (GTK_STACK (self->outer_stack),
                                     n == 0 ? "empty" : "split");

  if (reselect)
    g_ptr_array_add (many, reselect);
  for (guint i = 0; i < many->len; i++)
    gtk_list_box_select_row (GTK_LIST_BOX (self->list_box), g_ptr_array_index (many, i));
  if (many->len == 0)
    gtk_stack_set_visible_child_name (GTK_STACK (self->detail_stack), "none");
  g_ptr_array_unref (many);
  if (want) g_hash_table_unref (want);
}

/* ── Public API ─────────────────────────────────────────────────────────── */

void
sbv_computers_panel_load (SbvComputersPanel *self, SbvConnection *conn)
{
  self->conn = conn;
  gtk_stack_set_visible_child_name (GTK_STACK (self->outer_stack), "loading");
  gtk_spinner_start (GTK_SPINNER (self->spinner));
  sbv_computers_list_async (conn, NULL, on_computers_loaded, self);
}

/* Reloads the list after a group membership change, keeping the
 * computer selected so the Member Of section shows the new state. */
static void
on_member_of_changed (SbvMemberOf *section, gpointer user_data)
{
  (void) section;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (self->conn) sbv_computers_panel_load (self, self->conn);
  g_signal_emit (self, signals[SIGNAL_MEMBERSHIP_CHANGED], 0);
}

/* ── Helpers ────────────────────────────────────────────────────────────── */

static GtkWidget *
make_section_label (const char *title)
{
  GtkWidget *lbl = gtk_label_new (title);
  gtk_label_set_xalign (GTK_LABEL (lbl), 0);
  gtk_widget_add_css_class (lbl, "heading");
  gtk_widget_set_margin_top (lbl, 12);
  return lbl;
}

static GtkWidget *
make_field_row (const char *label_text, GtkWidget *widget)
{
  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  GtkWidget *lbl = gtk_label_new (label_text);
  gtk_label_set_xalign (GTK_LABEL (lbl), 1);
  gtk_widget_set_size_request (lbl, 140, -1);
  gtk_widget_add_css_class (lbl, "dim-label");
  gtk_box_append (GTK_BOX (box), lbl);
  gtk_widget_set_hexpand (widget, TRUE);
  gtk_box_append (GTK_BOX (box), widget);
  return box;
}

/* ── Raw attrs helpers ──────────────────────────────────────────────────── */

static GtkWidget *
make_raw_attr_row (const char *attr, const char *value, int label_width)
{
  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_widget_set_margin_top    (box, 2);
  gtk_widget_set_margin_bottom (box, 2);
  GtkWidget *lbl = gtk_label_new (attr);
  gtk_label_set_xalign (GTK_LABEL (lbl), 1.0);
  gtk_widget_set_size_request (lbl, label_width, -1);
  gtk_widget_add_css_class (lbl, "dim-label");
  gtk_box_append (GTK_BOX (box), lbl);
  GtkWidget *val = gtk_label_new (value);
  gtk_label_set_xalign (GTK_LABEL (val), 0.0);
  gtk_label_set_selectable (GTK_LABEL (val), TRUE);
  gtk_label_set_ellipsize (GTK_LABEL (val), PANGO_ELLIPSIZE_END);
  gtk_widget_set_hexpand (val, TRUE);
  gtk_widget_add_css_class (val, "monospace");
  gtk_box_append (GTK_BOX (box), val);
  return box;
}

static void
populate_raw_attrs (GtkWidget *box, GHashTable *attrs, int label_width)
{
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (box)) != NULL)
    gtk_box_remove (GTK_BOX (box), child);
  if (!attrs) return;
  GList *keys = g_list_sort (g_hash_table_get_keys (attrs), (GCompareFunc) g_strcmp0);
  for (GList *l = keys; l; l = l->next) {
    const char  *attr   = l->data;
    char       **vals   = g_hash_table_lookup (attrs, attr);
    char        *joined = sbv_attr_join_display (attr, vals);
    gtk_box_append (GTK_BOX (box), make_raw_attr_row (attr, joined, label_width));
    g_free (joined);
  }
  g_list_free (keys);
}

/* ── Paned position ─────────────────────────────────────────────────────── */

static void
on_paned_map (GtkWidget *widget, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (!self->paned_init) {
    int w = gtk_widget_get_width (widget);
    if (w > 0) {
      self->paned_init = TRUE;
      gtk_paned_set_position (GTK_PANED (widget), 280);
    }
  }
}

/* ── Move ───────────────────────────────────────────────────────────────── */

/* Move-dialog completion: reload so the list and DN show the new location;
 * reselect it by its new DN. */
static void
on_moved (SbvConnection *conn, const char *new_dn, gpointer user_data)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  g_free (self->pending_select_dn);
  self->pending_select_dn = g_strdup (new_dn);
  sbv_computers_panel_load (self, conn);
  g_signal_emit (self, signals[SIGNAL_MEMBERSHIP_CHANGED], 0);
}

/* "Move…" button beside the DN: pick a new OU or container for the
 * selected computer. */
static void
on_move_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (!self->conn || !self->selected_computer) return;
  GtkWidget *parent = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  sbv_move_dialog_show (parent ? GTK_WINDOW (parent) : NULL, self->conn,
                        sbv_computer_get_dn (self->selected_computer),
                        sbv_computer_get_sam (self->selected_computer),
                        on_moved, self);
}

/* "Permissions…" button beside the DN: shows who can read and change the
 * selected computer. */
static void
on_permissions_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  if (!self->conn || !self->selected_computer) return;
  GtkWidget *parent = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  sbv_security_dialog_show (parent ? GTK_WINDOW (parent) : NULL, self->conn,
                            sbv_computer_get_dn (self->selected_computer),
                            sbv_computer_get_sam (self->selected_computer));
}

/* ── Bulk actions (R8) ──────────────────────────────────────────────────── */

/* State for one bulk run. Holds a ref on the panel until it finishes. */
typedef struct {
  SbvComputersPanel *self;
  char              *done_text;
  GHashTable        *reselect;   /* lower-cased DNs to select afterwards */
  gboolean           moved;
  gboolean           membership;  /* group members change, so signal */
} BulkRun;

/* Greys out the bulk buttons and shows the spinner while a run is on. */
static void
set_bulk_busy (SbvComputersPanel *self, gboolean busy)
{
  gtk_widget_set_sensitive (self->bulk_buttons, !busy);
  gtk_widget_set_visible (self->bulk_spinner, busy);
  if (busy) gtk_spinner_start (GTK_SPINNER (self->bulk_spinner));
  else      gtk_spinner_stop  (GTK_SPINNER (self->bulk_spinner));
}

/* Bulk completion: report, then reload with the same computers selected.
 * A move changes DNs the Groups panel shows, so it signals that too. */
static void
on_bulk_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  BulkRun           *run  = user_data;
  SbvComputersPanel *self = run->self;
  GError            *err  = NULL;

  SbvBulkResult *r = sbv_bulk_run_finish (SBV_CONNECTION (source), result, &err);
  set_bulk_busy (self, FALSE);
  if (!r) {
    GtkWidget *win = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
    GtkWidget *dlg = sbv_message_dialog_new (win ? GTK_WINDOW (win) : NULL,
                                             "Couldn't start", err->message);
    adw_message_dialog_add_response (ADW_MESSAGE_DIALOG (dlg), "close", "_Close");
    gtk_window_present (GTK_WINDOW (dlg));
    g_error_free (err);
  } else {
    sbv_bulk_ui_report (GTK_WIDGET (self), run->done_text, r);
    sbv_bulk_result_free (r);
    g_clear_pointer (&self->reselect_dns, g_hash_table_unref);
    self->reselect_dns = g_steal_pointer (&run->reselect);
    if (self->conn) sbv_computers_panel_load (self, self->conn);
    if (run->membership) g_signal_emit (self, signals[SIGNAL_MEMBERSHIP_CHANGED], 0);
  }

  g_free (run->done_text);
  if (run->reselect) g_hash_table_unref (run->reselect);
  g_object_unref (self);
  g_free (run);
}

/* Runs `action` on the selected computers. `verb` starts the toast. For a
 * move, `arg` is the destination and the new DNs join the reselect set. */
static void
start_bulk (SbvComputersPanel *self, SbvBulkAction action, const char *verb,
            const char *arg, const char *suffix)
{
  GPtrArray *sel = selected_computers (self);
  if (sel->len == 0 || !self->conn) {
    g_ptr_array_unref (sel);
    return;
  }

  BulkRun *run   = g_new0 (BulkRun, 1);
  run->self      = g_object_ref (self);
  run->moved     = (action == SBV_BULK_MOVE);
  run->membership = (action == SBV_BULK_MOVE || action == SBV_BULK_ADD_TO_GROUP
                     || action == SBV_BULK_DELETE);
  run->reselect  = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  run->done_text = g_strdup_printf ("%s %u computer%s%s%s", verb, sel->len,
                                    sel->len == 1 ? "" : "s",
                                    suffix ? " " : "", suffix ? suffix : "");

  char **dns = g_new0 (char *, sel->len + 1);
  for (guint i = 0; i < sel->len; i++) {
    const char *dn = sbv_computer_get_dn (g_ptr_array_index (sel, i));
    dns[i] = g_strdup (dn);
    g_hash_table_add (run->reselect, g_ascii_strdown (dn, -1));
    char *rdn = NULL;
    if (run->moved && sbv_dn_split (dn, &rdn, NULL)) {
      char *moved = g_strdup_printf ("%s,%s", rdn, arg);
      g_hash_table_add (run->reselect, g_ascii_strdown (moved, -1));
      g_free (moved);
    }
    g_free (rdn);
  }
  g_ptr_array_unref (sel);

  set_bulk_busy (self, TRUE);
  sbv_bulk_run_async (self->conn, action, (const char * const *) dns, arg,
                      FALSE, NULL, on_bulk_done, run);
  g_strfreev (dns);
}

/* Names of the selected computers for confirmations. Caller frees. */
static char **
selected_names (SbvComputersPanel *self)
{
  GPtrArray *sel   = selected_computers (self);
  char     **names = g_new0 (char *, sel->len + 1);
  for (guint i = 0; i < sel->len; i++) {
    SbvComputer *c    = g_ptr_array_index (sel, i);
    const char  *name = sbv_computer_get_cn (c);
    if (!name || !*name) name = sbv_computer_get_sam (c);
    names[i] = g_strdup (name ? name : "?");
  }
  g_ptr_array_unref (sel);
  return names;
}

/* Asks to confirm, then runs `accept`. `heading_fmt` takes the count. */
static void
confirm_bulk (SbvComputersPanel *self, const char *heading_fmt,
              const char *accept_label, gboolean destructive,
              SbvBulkAcceptFn accept)
{
  char **names   = selected_names (self);
  char  *heading = g_strdup_printf (heading_fmt, g_strv_length (names));
  sbv_bulk_ui_confirm (GTK_WIDGET (self), heading, accept_label, destructive,
                       (const char * const *) names, accept, self);
  g_free (heading);
  g_strfreev (names);
}

/* Confirmed: enable the selected computers. */
static void
bulk_enable_accepted (gpointer user_data)
{
  start_bulk (SBV_COMPUTERS_PANEL (user_data), SBV_BULK_ENABLE, "Enabled", NULL, NULL);
}

/* Confirmed: disable the selected computers. */
static void
bulk_disable_accepted (gpointer user_data)
{
  start_bulk (SBV_COMPUTERS_PANEL (user_data), SBV_BULK_DISABLE, "Disabled", NULL, NULL);
}

/* Destination picked: move the selected computers there. */
static void
bulk_move_picked (SbvConnection *conn, const char *parent_dn, gpointer user_data)
{
  (void) conn;
  start_bulk (SBV_COMPUTERS_PANEL (user_data), SBV_BULK_MOVE, "Moved", parent_dn, NULL);
}

/* Bulk "Enable" button. */
static void
on_bulk_enable_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  confirm_bulk (SBV_COMPUTERS_PANEL (user_data), "Enable %u computers?",
                "_Enable", FALSE, bulk_enable_accepted);
}

/* Bulk "Disable" button. */
static void
on_bulk_disable_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  confirm_bulk (SBV_COMPUTERS_PANEL (user_data), "Disable %u computers?",
                "_Disable", TRUE, bulk_disable_accepted);
}

/* Bulk "Move…" button: pick a destination, then move. */
static void
on_bulk_move_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  GPtrArray         *sel  = selected_computers (self);
  char              *label = g_strdup_printf ("%u computers", sel->len);
  GtkWidget         *win  = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  sbv_move_dialog_pick (win ? GTK_WINDOW (win) : NULL, self->conn, label,
                        bulk_move_picked, self);
  g_free (label);
  g_ptr_array_unref (sel);
}

/* Confirmed: delete the selected computers. */
static void
bulk_delete_accepted (gpointer user_data)
{
  start_bulk (SBV_COMPUTERS_PANEL (user_data), SBV_BULK_DELETE, "Deleted", NULL, NULL);
}

/* Group picked: add the selected computers to it. */
static void
bulk_group_picked (SbvGroup *group, gpointer user_data)
{
  const char *name = sbv_group_get_display_name (group);
  if (!name || !*name) name = sbv_group_get_sam (group);
  char *suffix = g_strdup_printf ("to %s", name ? name : "the group");
  start_bulk (SBV_COMPUTERS_PANEL (user_data), SBV_BULK_ADD_TO_GROUP, "Added", sbv_group_get_dn (group), suffix);
  g_free (suffix);
}

/* Bulk "Add to Group…" button: pick a group, then add. */
static void
on_bulk_group_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (user_data);
  GtkWidget *win = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  sbv_member_of_pick_group (win ? GTK_WINDOW (win) : NULL, self->conn,
                            bulk_group_picked, g_object_ref (self),
                            g_object_unref);
}

/* Bulk "Delete" button. */
static void
on_bulk_delete_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  confirm_bulk (SBV_COMPUTERS_PANEL (user_data), "Delete %u computers? This can't be undone.",
                "_Delete", TRUE, bulk_delete_accepted);
}

/* Builds the page shown when several computers are selected. */
static GtkWidget *
build_bulk_page (SbvComputersPanel *self)
{
  self->bulk_page = adw_status_page_new ();
  adw_status_page_set_icon_name (ADW_STATUS_PAGE (self->bulk_page),
                                 "computer-symbolic");
  adw_status_page_set_description (ADW_STATUS_PAGE (self->bulk_page),
      "Ctrl+click adds or removes a computer. Shift+click selects a range. Use − below to drop one. "
      "Actions apply only to computers the current search and filter show.");

  GtkWidget *vbox = gtk_box_new (GTK_ORIENTATION_VERTICAL, 12);
  gtk_widget_set_halign (vbox, GTK_ALIGN_CENTER);

  self->bulk_buttons = gtk_box_new (GTK_ORIENTATION_VERTICAL, 8);
  struct { const char *label; GCallback cb; } btns[] = {
    { "Enable",  G_CALLBACK (on_bulk_enable_clicked)  },
    { "Disable", G_CALLBACK (on_bulk_disable_clicked) },
    { "Move…",   G_CALLBACK (on_bulk_move_clicked)    },
    { "Add to Group…", G_CALLBACK (on_bulk_group_clicked) },
    { "Delete",  G_CALLBACK (on_bulk_delete_clicked)  },
  };
  GtkWidget *row = NULL;
  for (gsize i = 0; i < G_N_ELEMENTS (btns); i++) {
    if (i % 3 == 0) {
      row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
      gtk_widget_set_halign (row, GTK_ALIGN_CENTER);
      gtk_box_append (GTK_BOX (self->bulk_buttons), row);
    }
    GtkWidget *b = gtk_button_new_with_label (btns[i].label);
    gtk_widget_add_css_class (b, "pill");
    if (btns[i].cb == G_CALLBACK (on_bulk_delete_clicked))
      gtk_widget_add_css_class (b, "destructive-action");
    g_signal_connect (b, "clicked", btns[i].cb, self);
    gtk_box_append (GTK_BOX (row), b);
  }
  gtk_box_append (GTK_BOX (vbox), self->bulk_buttons);

  self->bulk_spinner = gtk_spinner_new ();
  gtk_widget_set_visible (self->bulk_spinner, FALSE);
  gtk_box_append (GTK_BOX (vbox), self->bulk_spinner);

  self->bulk_selection = sbv_bulk_ui_selection_new (GTK_LIST_BOX (self->list_box));
  gtk_box_append (GTK_BOX (vbox), self->bulk_selection);

  adw_status_page_set_child (ADW_STATUS_PAGE (self->bulk_page), vbox);
  return self->bulk_page;
}

/* ── GObject init ───────────────────────────────────────────────────────── */

static void
sbv_computers_panel_finalize (GObject *object)
{
  SbvComputersPanel *self = SBV_COMPUTERS_PANEL (object);
  g_free (self->filter_text);
  g_free (self->pending_select_dn);
  g_clear_pointer (&self->reselect_dns, g_hash_table_unref);
  g_clear_object (&self->selected_computer);
  if (self->working_spns) g_ptr_array_unref (self->working_spns);
  G_OBJECT_CLASS (sbv_computers_panel_parent_class)->finalize (object);
}

/* Registers finalize and the "membership-changed" signal. It fires after
 * a computer joins or leaves a group, or computers move, so the window
 * can reload the Groups panel. */
static void sbv_computers_panel_class_init (SbvComputersPanelClass *klass)
{
  G_OBJECT_CLASS (klass)->finalize = sbv_computers_panel_finalize;
  signals[SIGNAL_MEMBERSHIP_CHANGED] =
    g_signal_new ("membership-changed", G_TYPE_FROM_CLASS (klass),
                  G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);
}

static void
sbv_computers_panel_init (SbvComputersPanel *self)
{
  gtk_orientable_set_orientation (GTK_ORIENTABLE (self), GTK_ORIENTATION_VERTICAL);
  gtk_widget_set_vexpand (GTK_WIDGET (self), TRUE);

  self->outer_stack = gtk_stack_new ();
  gtk_widget_set_vexpand (self->outer_stack, TRUE);

  /* Loading */
  {
    GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_valign (box, GTK_ALIGN_CENTER);
    gtk_widget_set_halign (box, GTK_ALIGN_CENTER);
    self->spinner = gtk_spinner_new ();
    gtk_box_append (GTK_BOX (box), self->spinner);
    gtk_stack_add_named (GTK_STACK (self->outer_stack), box, "loading");
  }

  /* Empty */
  {
    GtkWidget *empty = adw_status_page_new ();
    adw_status_page_set_icon_name (ADW_STATUS_PAGE (empty),
                                    "computer-symbolic");
    adw_status_page_set_title (ADW_STATUS_PAGE (empty), "No Computers Found");
    gtk_stack_add_named (GTK_STACK (self->outer_stack), empty, "empty");
  }

  /* Split view */
  {
    self->paned = gtk_paned_new (GTK_ORIENTATION_HORIZONTAL);
    GtkWidget *paned = self->paned;
    g_signal_connect (paned, "map", G_CALLBACK (on_paned_map), self);

    /* ── Left: search + list ── */
    GtkWidget *left_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);

    GtkWidget *toolbar = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_top    (toolbar, 6);
    gtk_widget_set_margin_bottom (toolbar, 6);
    gtk_widget_set_margin_start  (toolbar, 8);
    gtk_widget_set_margin_end    (toolbar, 8);

    self->search_entry = gtk_search_entry_new ();
    gtk_widget_set_hexpand (self->search_entry, TRUE);
    gtk_widget_set_tooltip_text (self->search_entry, "Search computers");
    g_signal_connect (self->search_entry, "search-changed",
                      G_CALLBACK (on_search_changed), self);
    gtk_box_append (GTK_BOX (toolbar), self->search_entry);

    self->add_btn = gtk_button_new_from_icon_name ("list-add-symbolic");
    gtk_widget_add_css_class (self->add_btn, "flat");
    gtk_widget_set_tooltip_text (self->add_btn, "Create computer");
    g_signal_connect (self->add_btn, "clicked",
                      G_CALLBACK (on_add_computer_btn_clicked), self);
    gtk_box_append (GTK_BOX (toolbar), self->add_btn);

    gtk_box_append (GTK_BOX (left_box), toolbar);

    GtkWidget *filter_bar = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_bottom (filter_bar, 6);
    gtk_widget_set_margin_start  (filter_bar, 8);
    gtk_widget_set_margin_end    (filter_bar, 8);
    self->disabled_toggle = add_filter_toggle (self, filter_bar, "Disabled",
                                               "Show only disabled computers");
    self->nodns_toggle    = add_filter_toggle (self, filter_bar, "No DNS",
        "Show only computers whose DNS host name has no A or AAAA record in "
        "the DC's DNS zones, or that have no DNS host name");
    gtk_box_append (GTK_BOX (left_box), filter_bar);

    GtkWidget *age_bar = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_bottom (age_bar, 6);
    gtk_widget_set_margin_start  (age_bar, 8);
    gtk_widget_set_margin_end    (age_bar, 8);
    self->inactive_toggle = add_filter_toggle (self, age_bar, "Inactive",
        "Show only computers with no logon in the number of days given. "
        "Computers that never logged on show once they are that old. The "
        "logon time replicates, so it can lag by up to two weeks.");
    self->days_spin = gtk_spin_button_new_with_range (1, 3650, 1);
    gtk_spin_button_set_value (GTK_SPIN_BUTTON (self->days_spin), 90);
    gtk_widget_set_tooltip_text (self->days_spin, "Days used by the Inactive filter");
    g_signal_connect (self->days_spin, "value-changed", G_CALLBACK (on_days_changed), self);
    gtk_box_append (GTK_BOX (age_bar), self->days_spin);
    GtkWidget *days_lbl = gtk_label_new ("days");
    gtk_widget_add_css_class (days_lbl, "dim-label");
    gtk_box_append (GTK_BOX (age_bar), days_lbl);
    gtk_box_append (GTK_BOX (left_box), age_bar);

    gtk_box_append (GTK_BOX (left_box),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));

    GtkWidget *list_scroll = gtk_scrolled_window_new ();
    gtk_widget_set_vexpand (list_scroll, TRUE);
    gtk_widget_set_size_request (list_scroll, 240, -1);

    self->list_box = gtk_list_box_new ();
    gtk_list_box_set_selection_mode (GTK_LIST_BOX (self->list_box),
                                      GTK_SELECTION_MULTIPLE);
    /* A single-click activation adds the row to a multiple selection
     * without clearing it, so plain clicks would pile up. */
    gtk_list_box_set_activate_on_single_click (GTK_LIST_BOX (self->list_box), FALSE);
    gtk_list_box_set_filter_func (GTK_LIST_BOX (self->list_box),
                                   filter_func, self, NULL);
    GtkWidget *no_match = gtk_label_new ("No computers match");
    gtk_widget_add_css_class (no_match, "dim-label");
    gtk_widget_set_margin_top    (no_match, 12);
    gtk_widget_set_margin_bottom (no_match, 12);
    gtk_list_box_set_placeholder (GTK_LIST_BOX (self->list_box), no_match);
    gtk_widget_add_css_class (self->list_box, "boxed-list");
    g_signal_connect (self->list_box, "selected-rows-changed",
                      G_CALLBACK (on_selection_changed), self);
    gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (list_scroll),
                                    self->list_box);
    gtk_box_append (GTK_BOX (left_box), list_scroll);

    gtk_paned_set_start_child (GTK_PANED (paned), left_box);

    /* ── Right: detail stack ── */
    self->detail_stack = gtk_stack_new ();
    gtk_widget_set_hexpand (self->detail_stack, TRUE);

    /* "none" page */
    GtkWidget *none_page = adw_status_page_new ();
    adw_status_page_set_title (ADW_STATUS_PAGE (none_page), "Select a Computer");
    adw_status_page_set_icon_name (ADW_STATUS_PAGE (none_page),
                                    "computer-symbolic");
    gtk_stack_add_named (GTK_STACK (self->detail_stack), none_page, "none");
    gtk_stack_add_named (GTK_STACK (self->detail_stack),
                         build_bulk_page (self), "bulk");

    /* "detail" page */
    GtkWidget *detail_scroll = gtk_scrolled_window_new ();
    gtk_widget_set_vexpand (detail_scroll, TRUE);
    gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (detail_scroll),
                                    GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);

    GtkWidget *form = gtk_box_new (GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top    (form, 16);
    gtk_widget_set_margin_bottom (form, 24);
    gtk_widget_set_margin_start  (form, 20);
    gtk_widget_set_margin_end    (form, 20);

    /* ── Identity ── */
    gtk_box_append (GTK_BOX (form), make_section_label ("Identity"));

    self->dn_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->dn_label), 0);
    gtk_label_set_ellipsize (GTK_LABEL (self->dn_label), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_selectable (GTK_LABEL (self->dn_label), TRUE);
    gtk_widget_add_css_class (self->dn_label, "monospace");
    {
      GtkWidget *dn_box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
      gtk_widget_set_hexpand (self->dn_label, TRUE);
      gtk_box_append (GTK_BOX (dn_box), self->dn_label);
      GtkWidget *move_btn = gtk_button_new_with_label ("Move…");
      gtk_widget_set_tooltip_text (move_btn, "Move to another OU or container");
      g_signal_connect (move_btn, "clicked", G_CALLBACK (on_move_clicked), self);
      gtk_box_append (GTK_BOX (dn_box), move_btn);
      GtkWidget *perm_btn = gtk_button_new_with_label ("Permissions…");
      gtk_widget_set_tooltip_text (perm_btn, "Show who can read and change this computer");
      g_signal_connect (perm_btn, "clicked", G_CALLBACK (on_permissions_clicked), self);
      gtk_box_append (GTK_BOX (dn_box), perm_btn);
      gtk_box_append (GTK_BOX (form), make_field_row ("DN", dn_box));
    }

    self->cn_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->cn_label), 0);
    gtk_box_append (GTK_BOX (form), make_field_row ("Computer Name", self->cn_label));

    self->sam_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->sam_label), 0);
    gtk_widget_add_css_class (self->sam_label, "monospace");
    gtk_box_append (GTK_BOX (form), make_field_row ("Account Name", self->sam_label));

    /* ── Operating System ── */
    gtk_box_append (GTK_BOX (form), make_section_label ("Operating System"));

    self->os_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->os_label), 0);
    gtk_box_append (GTK_BOX (form), make_field_row ("OS", self->os_label));

    self->os_version_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->os_version_label), 0);
    gtk_widget_add_css_class (self->os_version_label, "monospace");
    gtk_box_append (GTK_BOX (form), make_field_row ("Version", self->os_version_label));

    self->os_sp_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->os_sp_label), 0);
    gtk_box_append (GTK_BOX (form), make_field_row ("Service Pack", self->os_sp_label));

    /* ── Account ── */
    gtk_box_append (GTK_BOX (form), make_section_label ("Account"));

    self->dns_hostname_entry = gtk_entry_new ();
    gtk_entry_set_placeholder_text (GTK_ENTRY (self->dns_hostname_entry),
                                     "host.example.com");
    gtk_widget_add_css_class (self->dns_hostname_entry, "monospace");
    gtk_box_append (GTK_BOX (form),
                    make_field_row ("DNS Hostname", self->dns_hostname_entry));

    self->dns_state_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->dns_state_label), 0);
    gtk_box_append (GTK_BOX (form), make_field_row ("DNS Record", self->dns_state_label));

    self->activity_label = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->activity_label), 0);
    gtk_widget_set_tooltip_text (self->activity_label,
        "From lastLogonTimestamp, which replicates and can lag the real last "
        "logon by up to two weeks.");
    gtk_box_append (GTK_BOX (form), make_field_row ("Last Logon", self->activity_label));

    self->description_entry = gtk_entry_new ();
    gtk_entry_set_placeholder_text (GTK_ENTRY (self->description_entry),
                                     "Description");
    gtk_box_append (GTK_BOX (form),
                    make_field_row ("Description", self->description_entry));

    self->enabled_check = gtk_check_button_new_with_label ("Account enabled");
    gtk_widget_set_margin_start (self->enabled_check, 148);
    gtk_box_append (GTK_BOX (form), self->enabled_check);

    /* Save button + error */
    GtkWidget *save_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top (save_box, 8);
    self->save_btn = gtk_button_new_with_label ("Save Changes");
    gtk_widget_add_css_class (self->save_btn, "suggested-action");
    gtk_widget_set_halign (self->save_btn, GTK_ALIGN_START);
    gtk_widget_set_margin_start (self->save_btn, 148);
    g_signal_connect (self->save_btn, "clicked",
                      G_CALLBACK (on_save_clicked), self);
    gtk_box_append (GTK_BOX (save_box), self->save_btn);

    self->save_error = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->save_error), 0);
    gtk_label_set_wrap (GTK_LABEL (self->save_error), TRUE);
    gtk_widget_add_css_class (self->save_error, "error");
    gtk_widget_set_margin_start (self->save_error, 148);
    gtk_widget_set_visible (self->save_error, FALSE);
    gtk_box_append (GTK_BOX (save_box), self->save_error);
    gtk_box_append (GTK_BOX (form), save_box);

    /* ── Member Of ── */
    gtk_box_append (GTK_BOX (form),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append (GTK_BOX (form), make_section_label ("Member Of"));
    self->member_of = sbv_member_of_new ();
    g_signal_connect (self->member_of, "changed",
                      G_CALLBACK (on_member_of_changed), self);
    gtk_box_append (GTK_BOX (form), self->member_of);

    /* ── Service Principal Names (editable) ── */
    gtk_box_append (GTK_BOX (form),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append (GTK_BOX (form), make_section_label ("Service Principal Names"));

    /* Warning banner — shown only when pwdLastSet == 0. The directory
     * will accept the modify, but the SPN is non-functional until the
     * computer joins the domain and acquires key material, so we
     * disable the editor outright. */
    self->spn_warning_label = gtk_label_new (
      "Computer must be initialized (joined domain) before SPNs can be registered.");
    gtk_label_set_xalign (GTK_LABEL (self->spn_warning_label), 0);
    gtk_label_set_wrap (GTK_LABEL (self->spn_warning_label), TRUE);
    gtk_widget_add_css_class (self->spn_warning_label, "warning");
    gtk_widget_set_margin_start (self->spn_warning_label, 148);
    gtk_widget_set_visible (self->spn_warning_label, FALSE);
    gtk_box_append (GTK_BOX (form), self->spn_warning_label);

    GtkWidget *spn_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_start (spn_box, 148);

    self->spn_list_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append (GTK_BOX (spn_box), self->spn_list_box);

    self->spn_empty_label = gtk_label_new ("\xe2\x80\x94");
    gtk_label_set_xalign (GTK_LABEL (self->spn_empty_label), 0);
    gtk_widget_add_css_class (self->spn_empty_label, "dim-label");
    gtk_box_append (GTK_BOX (spn_box), self->spn_empty_label);

    GtkWidget *add_row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_top (add_row, 4);
    self->spn_new_entry = gtk_entry_new ();
    gtk_entry_set_placeholder_text (GTK_ENTRY (self->spn_new_entry),
                                     "service/host.example.com");
    gtk_widget_add_css_class (self->spn_new_entry, "monospace");
    gtk_widget_set_hexpand (self->spn_new_entry, TRUE);
    g_signal_connect (self->spn_new_entry, "activate",
                      G_CALLBACK (on_spn_entry_activate), self);
    gtk_box_append (GTK_BOX (add_row), self->spn_new_entry);

    self->spn_add_btn = gtk_button_new_with_label ("Add");
    g_signal_connect (self->spn_add_btn, "clicked",
                      G_CALLBACK (on_spn_add_clicked), self);
    gtk_box_append (GTK_BOX (add_row), self->spn_add_btn);
    gtk_box_append (GTK_BOX (spn_box), add_row);

    self->spn_save_btn = gtk_button_new_with_label ("Save SPNs");
    gtk_widget_add_css_class (self->spn_save_btn, "suggested-action");
    gtk_widget_set_halign (self->spn_save_btn, GTK_ALIGN_START);
    gtk_widget_set_margin_top (self->spn_save_btn, 4);
    gtk_widget_set_sensitive (self->spn_save_btn, FALSE);
    g_signal_connect (self->spn_save_btn, "clicked",
                      G_CALLBACK (on_spn_save_clicked), self);
    gtk_box_append (GTK_BOX (spn_box), self->spn_save_btn);

    self->spn_save_error = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->spn_save_error), 0);
    gtk_label_set_wrap (GTK_LABEL (self->spn_save_error), TRUE);
    gtk_widget_add_css_class (self->spn_save_error, "error");
    gtk_widget_set_visible (self->spn_save_error, FALSE);
    gtk_box_append (GTK_BOX (spn_box), self->spn_save_error);

    gtk_box_append (GTK_BOX (form), spn_box);

    /* ── All LDAP Attributes ── */
    gtk_box_append (GTK_BOX (form),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append (GTK_BOX (form), make_section_label ("All LDAP Attributes"));

    self->raw_attrs_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append (GTK_BOX (form), self->raw_attrs_box);

    /* ── Danger zone ── */
    gtk_box_append (GTK_BOX (form),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
    gtk_box_append (GTK_BOX (form), make_section_label ("Danger Zone"));

    {
      GtkWidget *del_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
      gtk_widget_set_margin_top (del_box, 4);

      self->delete_btn = gtk_button_new_with_label ("Delete Computer…");
      gtk_widget_add_css_class (self->delete_btn, "destructive-action");
      gtk_widget_set_halign (self->delete_btn, GTK_ALIGN_START);
      gtk_widget_set_margin_start (self->delete_btn, 148);
      g_signal_connect (self->delete_btn, "clicked",
                        G_CALLBACK (on_delete_computer_btn_clicked), self);
      gtk_box_append (GTK_BOX (del_box), self->delete_btn);

      self->delete_error = gtk_label_new ("");
      gtk_label_set_xalign (GTK_LABEL (self->delete_error), 0);
      gtk_label_set_wrap (GTK_LABEL (self->delete_error), TRUE);
      gtk_widget_add_css_class (self->delete_error, "error");
      gtk_widget_set_margin_start (self->delete_error, 148);
      gtk_widget_set_visible (self->delete_error, FALSE);
      gtk_box_append (GTK_BOX (del_box), self->delete_error);
      gtk_box_append (GTK_BOX (form), del_box);
    }

    gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (detail_scroll), form);
    gtk_stack_add_named (GTK_STACK (self->detail_stack), detail_scroll, "detail");

    gtk_paned_set_end_child (GTK_PANED (paned), self->detail_stack);
    gtk_stack_add_named (GTK_STACK (self->outer_stack), paned, "split");
  }

  gtk_box_append (GTK_BOX (self), self->outer_stack);
}

GtkWidget *
sbv_computers_panel_new (void)
{
  return g_object_new (SBV_TYPE_COMPUTERS_PANEL, NULL);
}
