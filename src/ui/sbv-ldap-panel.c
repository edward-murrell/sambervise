#include "sbv-ldap-panel.h"
#include "../backend/sbv-ldap-browse.h"
#include "../backend/sbv-queries.h"
#include "sbv-security-dialog.h"
#include "../model/sbv-ldap-node.h"
#include "../model/sbv-attr-format.h"

#include <adwaita.h>
#include <string.h>

/* Per-attribute editor row. The detail pane keeps a flat list of these so
 * Save Changes can diff them against `loaded_attrs` and emit one batched
 * LDAP modify request. Each value has its own entry, so values may hold
 * any text, semicolons included. */
typedef struct {
  char      *attr;            /* attribute name; NULL for a freshly-added,
                                 not-yet-named row                          */
  GtkWidget *row;              /* outer GtkBox holding the widgets below     */
  GtkWidget *attr_label;       /* GtkLabel (existing attr) or NULL           */
  GtkWidget *attr_entry;       /* GtkEntry (newly-added attr) or NULL        */
  GtkWidget *values_box;       /* vertical GtkBox of value lines             */
  GPtrArray *value_entries;    /* GtkEntry per value, unowned                */
  GtkWidget *add_value_btn;
  GtkWidget *remove_btn;
  gboolean   is_new;           /* TRUE → was added via the "+" button        */
  gboolean   read_only;        /* decoded binary values, shown but not edited */
  gboolean   integer;          /* every loaded value was a whole number      */
  gboolean   marked_delete;    /* TRUE → row is rendered struck-through and
                                  contributes a MOD_DELETE on save           */
} AttrRow;

struct _SbvLdapPanel {
  GtkBox            parent;

  GtkWidget        *outer_stack;       /* "loading" | "empty" | "split"    */
  GtkWidget        *spinner;
  GtkWidget        *paned;
  gboolean          paned_init;

  /* Filter search */
  GtkWidget        *search_entry;      /* GtkSearchEntry — LDAP filter      */
  GtkWidget        *search_status;     /* "47 matches", "Truncated", errors */
  GtkWidget        *left_stack;        /* "tree" | "results"                */
  char             *active_filter;     /* current applied filter, or NULL   */

  /* Saved filters */
  GtkWidget        *queries_btn;       /* GtkMenuButton                      */
  GtkWidget        *queries_box;       /* one row per saved filter           */
  GtkWidget        *query_name;        /* name for saving the current filter */
  GtkWidget        *query_save;
  GtkWidget        *query_error;
  GPtrArray        *queries;           /* SbvQuery, sorted by name           */
  char             *queries_path;

  /* Tree view */
  GtkWidget        *tree_view;
  GListStore       *root_store;
  GtkTreeListModel *tree_model;
  GtkSingleSelection *selection;

  /* Flat results view */
  GtkWidget        *results_view;
  GListStore       *results_store;     /* GListStore<SbvLdapNode>           */
  GtkSingleSelection *results_selection;

  /* Detail pane */
  GtkWidget        *detail_stack;       /* "none" | "detail"                */
  GtkWidget        *detail_dn;
  GtkWidget        *attrs_box;          /* AttrRow widgets live here        */
  GtkWidget        *new_attr_name;
  GtkWidget        *new_attr_value;
  GtkWidget        *new_attr_btn;
  GtkWidget        *save_btn;
  GtkWidget        *save_error;

  /* Selection-tracked editor state */
  GHashTable       *loaded_attrs;       /* GHashTable<char*, GStrv> — copy
                                          of the most recently selected
                                          node's attrs at load time         */
  char             *loaded_dn;          /* DN whose attrs are loaded        */
  GPtrArray        *attr_rows;          /* GPtrArray<AttrRow*>              */

  SbvConnection    *conn;               /* unowned                         */
};

G_DEFINE_TYPE (SbvLdapPanel, sbv_ldap_panel, GTK_TYPE_BOX)

/* ── Forward declarations ──────────────────────────────────────────────── */
static GListModel *create_child_model    (gpointer item, gpointer user_data);
static void        rebuild_attr_rows     (SbvLdapPanel *self);
static void        load_node_into_editor (SbvLdapPanel *self, SbvLdapNode *node);
static void        update_save_sensitive (SbvLdapPanel *self);
static void        on_attr_remove_clicked (GtkButton *btn, gpointer user_data);
static void        on_attr_value_changed (GtkEditable *e, gpointer user_data);

/* ── attr-rows helpers ─────────────────────────────────────────────────── */

/* Free one AttrRow descriptor. Doesn't touch the GtkWidgets — those are
 * owned by the parent box and removed via gtk_box_remove. */
static void
attr_row_free (AttrRow *r)
{
  if (!r) return;
  g_free (r->attr);
  if (r->value_entries) g_ptr_array_unref (r->value_entries);
  g_free (r);
}

/* Returns TRUE when `text` is a whole decimal number, sign allowed. */
static gboolean
is_integer_text (const char *text)
{
  if (!text || !*text) return FALSE;
  char *end = NULL;
  g_ascii_strtoll (text, &end, 10);
  return end && end != text && *end == '\0';
}

/* The attribute name a row writes to: its fixed name, or what the user
 * typed for a new row. */
static const char *
row_attr_name (AttrRow *r)
{
  if (r->attr) return r->attr;
  return r->attr_entry ? gtk_editable_get_text (GTK_EDITABLE (r->attr_entry)) : "";
}

/* Collects the row's non-empty values as a NULL-terminated vector, or
 * NULL when there are none. Caller frees. */
static char **
row_values (AttrRow *r)
{
  GPtrArray *out = g_ptr_array_new ();
  for (guint i = 0; i < r->value_entries->len; i++) {
    const char *t = gtk_editable_get_text (g_ptr_array_index (r->value_entries, i));
    if (t && *t) g_ptr_array_add (out, g_strdup (t));
  }
  if (out->len == 0) {
    g_ptr_array_free (out, TRUE);
    return NULL;
  }
  g_ptr_array_add (out, NULL);
  return (char **) g_ptr_array_free (out, FALSE);
}

/* Returns TRUE when an integer row holds text that isn't a number. */
static gboolean
row_invalid (AttrRow *r)
{
  if (!r->integer || r->marked_delete) return FALSE;
  for (guint i = 0; i < r->value_entries->len; i++) {
    const char *t = gtk_editable_get_text (g_ptr_array_index (r->value_entries, i));
    if (t && *t && !is_integer_text (t)) return TRUE;
  }
  return FALSE;
}

/* Refreshes one value line's note and error state from its entry. */
static void
refresh_value_line (AttrRow *r, GtkWidget *entry)
{
  GtkWidget  *note = g_object_get_data (G_OBJECT (entry), "note-label");
  const char *text = gtk_editable_get_text (GTK_EDITABLE (entry));
  char       *n    = sbv_attr_note (row_attr_name (r), text);
  gtk_label_set_text (GTK_LABEL (note), n ? n : "");
  gtk_widget_set_visible (note, n != NULL);
  g_free (n);

  if (r->integer && *text && !is_integer_text (text)) {
    gtk_widget_add_css_class (entry, "error");
    gtk_widget_set_tooltip_text (entry, "This attribute holds a whole number");
  } else {
    gtk_widget_remove_css_class (entry, "error");
    gtk_widget_set_tooltip_text (entry, r->read_only
      ? "Shown decoded. Sambervise can't write binary values." : NULL);
  }
}

static void on_value_remove_clicked (GtkButton *btn, gpointer user_data);

/* Any edit on a row's name or value entry might affect the dirty state. */
static void
on_attr_value_changed (GtkEditable *e, gpointer user_data)
{
  AttrRow *r = g_object_get_data (G_OBJECT (e), "attr-row");
  if (r && g_object_get_data (G_OBJECT (e), "note-label"))
    refresh_value_line (r, GTK_WIDGET (e));
  update_save_sensitive (SBV_LDAP_PANEL (user_data));
}

/* Adds one value line (entry, note, remove button) to a row. */
static GtkWidget *
add_value_line (SbvLdapPanel *self, AttrRow *r, const char *value)
{
  GtkWidget *line = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);

  /* The entry with its note underneath, so the note never narrows it. */
  GtkWidget *column = gtk_box_new (GTK_ORIENTATION_VERTICAL, 2);
  gtk_widget_set_hexpand (column, TRUE);
  gtk_box_append (GTK_BOX (line), column);

  GtkWidget *entry = gtk_entry_new ();
  gtk_editable_set_text (GTK_EDITABLE (entry), value ? value : "");
  gtk_entry_set_placeholder_text (GTK_ENTRY (entry), "value");
  gtk_widget_add_css_class (entry, "monospace");
  gtk_editable_set_editable (GTK_EDITABLE (entry), !r->read_only);
  if (r->integer)
    gtk_entry_set_input_purpose (GTK_ENTRY (entry), GTK_INPUT_PURPOSE_NUMBER);
  gtk_box_append (GTK_BOX (column), entry);

  GtkWidget *note = gtk_label_new (NULL);
  gtk_label_set_xalign (GTK_LABEL (note), 0);
  gtk_widget_set_margin_start (note, 6);
  gtk_widget_add_css_class (note, "dim-label");
  gtk_widget_add_css_class (note, "caption");
  gtk_box_append (GTK_BOX (column), note);

  GtkWidget *rm = gtk_button_new_from_icon_name ("list-remove-symbolic");
  gtk_widget_add_css_class (rm, "flat");
  gtk_widget_set_valign (rm, GTK_ALIGN_START);
  gtk_widget_set_tooltip_text (rm, "Remove this value");
  gtk_widget_set_visible (rm, !r->read_only);
  g_object_set_data (G_OBJECT (rm), "attr-row", r);
  g_object_set_data (G_OBJECT (rm), "value-entry", entry);
  g_signal_connect (rm, "clicked", G_CALLBACK (on_value_remove_clicked), self);
  gtk_box_append (GTK_BOX (line), rm);

  g_object_set_data (G_OBJECT (entry), "attr-row", r);
  g_object_set_data (G_OBJECT (entry), "note-label", note);
  g_object_set_data (G_OBJECT (entry), "value-line", line);
  g_ptr_array_add (r->value_entries, entry);
  refresh_value_line (r, entry);
  g_signal_connect (entry, "changed", G_CALLBACK (on_attr_value_changed), self);

  gtk_box_append (GTK_BOX (r->values_box), line);
  return entry;
}

/* A value's remove button. The last value is cleared rather than removed,
 * so the row keeps an entry. Clearing every value deletes the attribute
 * on save. */
static void
on_value_remove_clicked (GtkButton *btn, gpointer user_data)
{
  SbvLdapPanel *self  = SBV_LDAP_PANEL (user_data);
  AttrRow      *r     = g_object_get_data (G_OBJECT (btn), "attr-row");
  GtkWidget    *entry = g_object_get_data (G_OBJECT (btn), "value-entry");
  if (!r || !entry) return;

  if (r->value_entries->len <= 1) {
    gtk_editable_set_text (GTK_EDITABLE (entry), "");
  } else {
    GtkWidget *line = g_object_get_data (G_OBJECT (entry), "value-line");
    g_ptr_array_remove (r->value_entries, entry);
    gtk_box_remove (GTK_BOX (r->values_box), line);
  }
  update_save_sensitive (self);
}

/* "+" beside a row's values: adds an empty value line and focuses it. */
static void
on_add_value_clicked (GtkButton *btn, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  AttrRow      *r    = g_object_get_data (G_OBJECT (btn), "attr-row");
  if (!r) return;
  gtk_widget_grab_focus (add_value_line (self, r, NULL));
  update_save_sensitive (self);
}

/* Build one editor row. For existing attributes the name is a label;
 * freshly-added rows show an entry instead so the user can pick a name.
 * `values` may be NULL for a new row. */
static AttrRow *
make_attr_row (SbvLdapPanel *self,
                const char   *attr,
                char        **values,
                gboolean      is_new)
{
  AttrRow *r = g_new0 (AttrRow, 1);
  r->attr          = attr ? g_strdup (attr) : NULL;
  r->is_new        = is_new;
  r->value_entries = g_ptr_array_new ();

  /* Decoded SIDs and GUIDs, and undecoded binary, can't be written back. */
  r->read_only = !is_new && (sbv_attr_is_binary (attr) ||
                             (values && values[0] &&
                              g_str_has_prefix (values[0], "<binary ")));
  r->integer = !is_new && !r->read_only && values && values[0];
  for (guint i = 0; r->integer && values[i]; i++)
    if (!is_integer_text (values[i])) r->integer = FALSE;

  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
  gtk_widget_set_margin_top    (box, 2);
  gtk_widget_set_margin_bottom (box, 2);
  r->row = box;

  if (is_new) {
    r->attr_entry = gtk_entry_new ();
    gtk_entry_set_placeholder_text (GTK_ENTRY (r->attr_entry), "attribute");
    gtk_widget_set_size_request (r->attr_entry, 200, -1);
    gtk_widget_set_valign (r->attr_entry, GTK_ALIGN_START);
    gtk_widget_add_css_class (r->attr_entry, "monospace");
    g_signal_connect (r->attr_entry, "changed",
                      G_CALLBACK (on_attr_value_changed), self);
    gtk_box_append (GTK_BOX (box), r->attr_entry);
  } else {
    r->attr_label = gtk_label_new (attr ?: "");
    gtk_label_set_xalign (GTK_LABEL (r->attr_label), 1.0);
    gtk_widget_set_size_request (r->attr_label, 200, -1);
    gtk_widget_set_valign (r->attr_label, GTK_ALIGN_START);
    gtk_widget_set_margin_top (r->attr_label, 8);
    gtk_widget_add_css_class (r->attr_label, "dim-label");
    gtk_box_append (GTK_BOX (box), r->attr_label);
  }

  r->values_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
  gtk_widget_set_hexpand (r->values_box, TRUE);
  gtk_box_append (GTK_BOX (box), r->values_box);
  if (values && values[0])
    for (guint i = 0; values[i]; i++) add_value_line (self, r, values[i]);
  else
    add_value_line (self, r, NULL);

  r->add_value_btn = gtk_button_new_from_icon_name ("list-add-symbolic");
  gtk_widget_add_css_class (r->add_value_btn, "flat");
  gtk_widget_set_valign (r->add_value_btn, GTK_ALIGN_START);
  gtk_widget_set_tooltip_text (r->add_value_btn, "Add another value");
  gtk_widget_set_sensitive (r->add_value_btn, !r->read_only);
  g_object_set_data (G_OBJECT (r->add_value_btn), "attr-row", r);
  g_signal_connect (r->add_value_btn, "clicked",
                    G_CALLBACK (on_add_value_clicked), self);
  gtk_box_append (GTK_BOX (box), r->add_value_btn);

  r->remove_btn = gtk_button_new_from_icon_name ("user-trash-symbolic");
  gtk_widget_add_css_class (r->remove_btn, "flat");
  gtk_widget_set_valign (r->remove_btn, GTK_ALIGN_START);
  gtk_widget_set_tooltip_text (r->remove_btn, "Mark attribute for deletion");
  g_object_set_data (G_OBJECT (r->remove_btn), "attr-row", r);
  g_signal_connect (r->remove_btn, "clicked",
                    G_CALLBACK (on_attr_remove_clicked), self);
  gtk_box_append (GTK_BOX (box), r->remove_btn);

  return r;
}

/* "Trash" button on a row: existing rows are marked-for-delete (struck
 * through, values disabled, save will issue a MOD_DELETE); new rows are
 * removed outright since they never existed on the directory. */
static void
on_attr_remove_clicked (GtkButton *btn, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  AttrRow      *r    = g_object_get_data (G_OBJECT (btn), "attr-row");
  if (!r) return;

  if (r->is_new) {
    for (guint i = 0; i < self->attr_rows->len; i++) {
      if (g_ptr_array_index (self->attr_rows, i) == r) {
        gtk_box_remove (GTK_BOX (self->attrs_box), r->row);
        g_ptr_array_remove_index (self->attr_rows, i);
        break;
      }
    }
  } else {
    r->marked_delete = !r->marked_delete;
    gtk_widget_set_sensitive (r->values_box, !r->marked_delete);
    gtk_widget_set_sensitive (r->add_value_btn, !r->marked_delete && !r->read_only);
    if (r->marked_delete) {
      gtk_widget_add_css_class    (r->row, "dim-label");
      gtk_widget_set_tooltip_text (r->remove_btn, "Undo deletion");
    } else {
      gtk_widget_remove_css_class (r->row, "dim-label");
      gtk_widget_set_tooltip_text (r->remove_btn, "Mark attribute for deletion");
    }
  }
  update_save_sensitive (self);
}

/* "+ Add attribute" button — append a fresh editor row in is_new state. */
static void
on_new_attr_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  AttrRow *r = make_attr_row (self, NULL, NULL, TRUE);
  g_ptr_array_add (self->attr_rows, r);
  gtk_box_append (GTK_BOX (self->attrs_box), r->row);
  if (r->attr_entry)
    gtk_widget_grab_focus (r->attr_entry);
  update_save_sensitive (self);
}

/* Returns TRUE if the value vectors `a` and `b` contain the same set of
 * strings (order- and duplicate-insensitive — AD treats most attrs as
 * sets, and the order values are listed in isn't meaningful). */
static gboolean
values_equal_set (char **a, char **b)
{
  guint na = 0, nb = 0;
  if (a) while (a[na]) na++;
  if (b) while (b[nb]) nb++;
  if (na != nb) return FALSE;
  for (guint i = 0; i < na; i++) {
    gboolean found = FALSE;
    for (guint j = 0; j < nb; j++) {
      if (g_strcmp0 (a[i], b[j]) == 0) { found = TRUE; break; }
    }
    if (!found) return FALSE;
  }
  return TRUE;
}

/* Returns TRUE if the editor state differs from `loaded_attrs`. */
static gboolean
editor_is_dirty (SbvLdapPanel *self)
{
  if (!self->attr_rows) return FALSE;

  for (guint i = 0; i < self->attr_rows->len; i++) {
    AttrRow *r = g_ptr_array_index (self->attr_rows, i);

    if (r->is_new) {
      const char *name = row_attr_name (r);
      char      **vals = row_values (r);
      gboolean    some = name && *name && vals;
      g_strfreev (vals);
      if (some) return TRUE;
      continue;
    }

    if (r->marked_delete) return TRUE;

    char   **orig = self->loaded_attrs && r->attr
      ? g_hash_table_lookup (self->loaded_attrs, r->attr) : NULL;
    char   **cur  = row_values (r);
    gboolean same = values_equal_set (orig, cur);
    g_strfreev (cur);
    if (!same) return TRUE;
  }
  return FALSE;
}

/* Returns TRUE when any row holds a value that can't be saved. */
static gboolean
editor_is_invalid (SbvLdapPanel *self)
{
  if (!self->attr_rows) return FALSE;
  for (guint i = 0; i < self->attr_rows->len; i++)
    if (row_invalid (g_ptr_array_index (self->attr_rows, i))) return TRUE;
  return FALSE;
}

/* Toggle the Save button based on whether the editor has unsaved changes
 * that are all valid. */
static void
update_save_sensitive (SbvLdapPanel *self)
{
  gtk_widget_set_sensitive (self->save_btn,
                            editor_is_dirty (self) && !editor_is_invalid (self));
}

/* ── Save ──────────────────────────────────────────────────────────────── */

/* Refresh-attrs completion, after a save or a manual refresh: replace
 * loaded_attrs with the DC's view and rebuild rows so the editor mirrors
 * what's actually persisted. */
static void
on_attrs_refreshed_after_save (GObject *source, GAsyncResult *result,
                                gpointer user_data)
{
  SbvLdapPanel  *self = SBV_LDAP_PANEL (user_data);
  SbvConnection *conn = SBV_CONNECTION (source);
  GError        *err  = NULL;

  GHashTable *attrs = sbv_ldap_browse_attrs_finish (conn, result, &err);
  if (!attrs) {
    if (err) {
      g_warning ("attrs refresh failed: %s", err->message);
      g_error_free (err);
    }
    return;
  }
  g_clear_pointer (&self->loaded_attrs, g_hash_table_unref);
  self->loaded_attrs = attrs;
  rebuild_attr_rows (self);
  update_save_sensitive (self);
}

/* Async-completion for the modify itself. On success, kick off a re-read of
 * the entry so DC-side normalisation (e.g. attribute case, value collapse)
 * is reflected in the editor. */
static void
on_save_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvLdapPanel  *self = SBV_LDAP_PANEL (user_data);
  SbvConnection *conn = SBV_CONNECTION (source);
  GError        *err  = NULL;

  gtk_widget_set_sensitive (self->save_btn, TRUE);

  if (!sbv_ldap_browse_modify_finish (conn, result, &err)) {
    gtk_label_set_text (GTK_LABEL (self->save_error),
                        err ? err->message : "Modify failed.");
    gtk_widget_set_visible (self->save_error, TRUE);
    if (err) g_error_free (err);
    return;
  }

  if (self->loaded_dn)
    sbv_ldap_browse_attrs_async (conn, self->loaded_dn, NULL,
                                  on_attrs_refreshed_after_save, self);
}

/* "Save Changes" button: diff editor vs loaded_attrs into a list of mods
 * and dispatch. */
static void
on_save_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  if (!self->conn || !self->loaded_dn || editor_is_invalid (self)) return;

  gtk_widget_set_visible (self->save_error, FALSE);

  GPtrArray *mods = g_ptr_array_new_with_free_func (
    (GDestroyNotify) sbv_ldap_mod_free);

  for (guint i = 0; i < self->attr_rows->len; i++) {
    AttrRow *r = g_ptr_array_index (self->attr_rows, i);

    if (r->is_new) {
      const char *name = row_attr_name (r);
      char      **vv   = row_values (r);
      if (name && *name && vv)
        g_ptr_array_add (mods,
          sbv_ldap_mod_new (SBV_LDAP_MOD_ADD, name,
                             (const char * const *) vv));
      g_strfreev (vv);
      continue;
    }

    if (r->marked_delete) {
      g_ptr_array_add (mods,
        sbv_ldap_mod_new (SBV_LDAP_MOD_DELETE, r->attr, NULL));
      continue;
    }

    char **orig = self->loaded_attrs && r->attr
      ? g_hash_table_lookup (self->loaded_attrs, r->attr) : NULL;
    char **cur  = row_values (r);
    if (!values_equal_set (orig, cur)) {
      if (cur)
        g_ptr_array_add (mods,
          sbv_ldap_mod_new (SBV_LDAP_MOD_REPLACE, r->attr,
                             (const char * const *) cur));
      else
        g_ptr_array_add (mods,
          sbv_ldap_mod_new (SBV_LDAP_MOD_DELETE, r->attr, NULL));
    }
    g_strfreev (cur);
  }

  if (mods->len == 0) {
    g_ptr_array_unref (mods);
    return;
  }

  gtk_widget_set_sensitive (self->save_btn, FALSE);
  sbv_ldap_browse_modify_async (self->conn, self->loaded_dn, mods,
                                 NULL, on_save_done, self);
  g_ptr_array_unref (mods);
}

/* ── Tree row factory ──────────────────────────────────────────────────── */

/* Factory "setup": each row is a GtkTreeExpander wrapping a label. */
static void
setup_row (GtkSignalListItemFactory *f, GtkListItem *item, gpointer ud)
{
  (void) f; (void) ud;
  GtkWidget *expander = gtk_tree_expander_new ();
  GtkWidget *label    = gtk_label_new (NULL);
  gtk_label_set_xalign (GTK_LABEL (label), 0);
  gtk_label_set_ellipsize (GTK_LABEL (label), PANGO_ELLIPSIZE_END);
  gtk_tree_expander_set_child (GTK_TREE_EXPANDER (expander), label);
  gtk_list_item_set_child (item, expander);
}

/* Factory "bind": pulls the SbvLdapNode out of its GtkTreeListRow wrapper
 * and updates the row's expander + label to reflect it. */
static void
bind_row (GtkSignalListItemFactory *f, GtkListItem *item, gpointer ud)
{
  (void) f; (void) ud;
  GtkTreeListRow *row      = gtk_list_item_get_item (item);
  GtkWidget      *expander = gtk_list_item_get_child (item);
  gtk_tree_expander_set_list_row (GTK_TREE_EXPANDER (expander), row);

  SbvLdapNode *node  = gtk_tree_list_row_get_item (row);
  GtkWidget   *label = gtk_tree_expander_get_child (GTK_TREE_EXPANDER (expander));
  gtk_label_set_text (GTK_LABEL (label),
                       sbv_ldap_node_get_label (node) ?: "");
  g_object_unref (node);
}

/* Factory for the flat results list: plain label, no expander. */
static void
setup_flat_row (GtkSignalListItemFactory *f, GtkListItem *item, gpointer ud)
{
  (void) f; (void) ud;
  GtkWidget *label = gtk_label_new (NULL);
  gtk_label_set_xalign (GTK_LABEL (label), 0);
  gtk_label_set_ellipsize (GTK_LABEL (label), PANGO_ELLIPSIZE_END);
  gtk_widget_set_margin_start (label, 6);
  gtk_widget_set_margin_end   (label, 6);
  gtk_list_item_set_child (item, label);
}

static void
bind_flat_row (GtkSignalListItemFactory *f, GtkListItem *item, gpointer ud)
{
  (void) f; (void) ud;
  SbvLdapNode *node  = gtk_list_item_get_item (item);
  GtkWidget   *label = gtk_list_item_get_child (item);
  gtk_label_set_text (GTK_LABEL (label),
                       sbv_ldap_node_get_label (node) ?: "");
}

/* ── Lazy children loading ─────────────────────────────────────────────── */

typedef struct {
  SbvLdapPanel *panel;
  SbvLdapNode  *node;
} ChildrenCtx;

static void
on_children_loaded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  ChildrenCtx  *ctx  = user_data;
  SbvConnection *conn = SBV_CONNECTION (source);
  GError        *err  = NULL;

  GListStore *children = sbv_ldap_browse_children_finish (conn, result, &err);
  sbv_ldap_node_set_loaded (ctx->node, TRUE);

  if (!children) {
    g_warning ("LDAP browse failed for %s: %s",
                sbv_ldap_node_get_dn (ctx->node),
                err ? err->message : "(no detail)");
    if (err) g_error_free (err);
    g_free (ctx);
    return;
  }

  GListStore *dest = sbv_ldap_node_get_children (ctx->node);
  guint n = g_list_model_get_n_items (G_LIST_MODEL (children));
  for (guint i = 0; i < n; i++) {
    SbvLdapNode *child = g_list_model_get_item (G_LIST_MODEL (children), i);
    g_list_store_append (dest, child);
    g_object_unref (child);
  }
  g_object_unref (children);
  g_free (ctx);
}

/* GtkTreeListModelCreateModelFunc — see comment in original file. */
static GListModel *
create_child_model (gpointer item, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  SbvLdapNode  *node = SBV_LDAP_NODE (item);

  if (sbv_ldap_node_get_has_children (node) == 0)
    return NULL;

  GListStore *children = sbv_ldap_node_get_children (node);

  if (!sbv_ldap_node_get_loaded (node) && self->conn) {
    sbv_ldap_node_set_loaded (node, TRUE);
    ChildrenCtx *ctx = g_new0 (ChildrenCtx, 1);
    ctx->panel = self;
    ctx->node  = node;
    sbv_ldap_browse_children_async (self->conn,
                                     sbv_ldap_node_get_dn (node),
                                     NULL, on_children_loaded, ctx);
  }

  return g_object_ref (G_LIST_MODEL (children));
}

/* ── Selection → editor ───────────────────────────────────────────────── */

/* Deep-copies the GHashTable<char*, GStrv> so subsequent edits to the node
 * (or save-induced refreshes) don't disturb the editor's notion of "loaded
 * state". */
static GHashTable *
clone_attrs (GHashTable *src)
{
  GHashTable *dst = g_hash_table_new_full (g_str_hash, g_str_equal,
                                            g_free,
                                            (GDestroyNotify) g_strfreev);
  if (!src) return dst;
  GHashTableIter it;
  gpointer       k, v;
  g_hash_table_iter_init (&it, src);
  while (g_hash_table_iter_next (&it, &k, &v)) {
    char **vv = (char **) v;
    guint n = 0;
    if (vv) while (vv[n]) n++;
    char **copy = g_new0 (char *, n + 1);
    for (guint i = 0; i < n; i++) copy[i] = g_strdup (vv[i]);
    g_hash_table_insert (dst, g_strdup (k), copy);
  }
  return dst;
}

/* Wipe the editor box and rebuild one row per attribute in `loaded_attrs`,
 * sorted alphabetically. */
static void
rebuild_attr_rows (SbvLdapPanel *self)
{
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (self->attrs_box)) != NULL)
    gtk_box_remove (GTK_BOX (self->attrs_box), child);

  if (self->attr_rows)
    g_ptr_array_set_size (self->attr_rows, 0);
  else
    self->attr_rows = g_ptr_array_new_with_free_func (
      (GDestroyNotify) attr_row_free);

  if (!self->loaded_attrs) return;

  GList *keys = g_list_sort (g_hash_table_get_keys (self->loaded_attrs),
                              (GCompareFunc) g_strcmp0);
  for (GList *l = keys; l; l = l->next) {
    const char  *attr   = l->data;
    char       **vals   = g_hash_table_lookup (self->loaded_attrs, attr);
    AttrRow *r = make_attr_row (self, attr, vals, FALSE);
    g_ptr_array_add (self->attr_rows, r);
    gtk_box_append (GTK_BOX (self->attrs_box), r->row);
  }
  g_list_free (keys);
}

/* Push a node into the editor: caches a copy of its attrs, rebuilds rows. */
static void
load_node_into_editor (SbvLdapPanel *self, SbvLdapNode *node)
{
  if (!node) {
    gtk_stack_set_visible_child_name (GTK_STACK (self->detail_stack), "none");
    g_clear_pointer (&self->loaded_dn, g_free);
    g_clear_pointer (&self->loaded_attrs, g_hash_table_unref);
    return;
  }

  g_free (self->loaded_dn);
  self->loaded_dn = g_strdup (sbv_ldap_node_get_dn (node));
  g_clear_pointer (&self->loaded_attrs, g_hash_table_unref);
  self->loaded_attrs = clone_attrs (sbv_ldap_node_get_attrs (node));

  gtk_label_set_text (GTK_LABEL (self->detail_dn), self->loaded_dn ?: "");
  rebuild_attr_rows (self);
  gtk_widget_set_visible (self->save_error, FALSE);
  update_save_sensitive (self);

  gtk_stack_set_visible_child_name (GTK_STACK (self->detail_stack), "detail");
}

/* Tree selection-changed handler. */
static void
on_tree_selection_changed (GtkSelectionModel *sel, guint position, guint n_items,
                            gpointer user_data)
{
  (void) position; (void) n_items;
  SbvLdapPanel    *self  = SBV_LDAP_PANEL (user_data);
  GObject *selected = gtk_single_selection_get_selected_item (
    GTK_SINGLE_SELECTION (sel));
  if (!selected) {
    load_node_into_editor (self, NULL);
    return;
  }
  GtkTreeListRow *row  = GTK_TREE_LIST_ROW (selected);
  SbvLdapNode    *node = gtk_tree_list_row_get_item (row);
  load_node_into_editor (self, node);
  g_object_unref (node);
}

/* Flat results selection-changed handler. */
static void
on_results_selection_changed (GtkSelectionModel *sel, guint position, guint n_items,
                               gpointer user_data)
{
  (void) position; (void) n_items;
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  GObject *selected = gtk_single_selection_get_selected_item (
    GTK_SINGLE_SELECTION (sel));
  if (!selected) {
    load_node_into_editor (self, NULL);
    return;
  }
  load_node_into_editor (self, SBV_LDAP_NODE (selected));
}

/* ── Filter search ────────────────────────────────────────────────────── */

/* Async-completion: replace the results store with the search hits. */
static void
on_search_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  SbvLdapPanel  *self = SBV_LDAP_PANEL (user_data);
  SbvConnection *conn = SBV_CONNECTION (source);
  GError        *err  = NULL;

  GListStore *hits = sbv_ldap_browse_search_finish (conn, result, &err);
  if (!hits) {
    gtk_label_set_text (GTK_LABEL (self->search_status),
                        err ? err->message : "Search failed.");
    if (err) g_error_free (err);
    return;
  }

  g_list_store_remove_all (self->results_store);
  guint n = g_list_model_get_n_items (G_LIST_MODEL (hits));
  for (guint i = 0; i < n; i++) {
    GObject *item = g_list_model_get_item (G_LIST_MODEL (hits), i);
    g_list_store_append (self->results_store, item);
    g_object_unref (item);
  }
  g_object_unref (hits);

  char *msg = g_strdup_printf ("%u match%s%s",
                                n, n == 1 ? "" : "es",
                                n >= 500 ? " — truncated, refine the filter" : "");
  gtk_label_set_text (GTK_LABEL (self->search_status), msg);
  g_free (msg);

  /* Auto-select the first hit so the editor is non-empty. */
  if (n > 0)
    gtk_single_selection_set_selected (self->results_selection, 0);
  else
    load_node_into_editor (self, NULL);
}

/* User pressed Enter or activated the search entry: dispatch the search. */
static void
on_search_activated (GtkSearchEntry *e, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  if (!self->conn) return;
  const char *filter = gtk_editable_get_text (GTK_EDITABLE (e));
  const char *base   = sbv_connection_get_base_dn (self->conn);
  if (!base || !*base) return;

  if (!filter || !*filter) {
    /* Empty filter clears the search — back to tree view. */
    g_clear_pointer (&self->active_filter, g_free);
    g_list_store_remove_all (self->results_store);
    gtk_label_set_text (GTK_LABEL (self->search_status), "");
    gtk_stack_set_visible_child_name (GTK_STACK (self->left_stack), "tree");
    return;
  }

  g_free (self->active_filter);
  self->active_filter = g_strdup (filter);
  gtk_label_set_text (GTK_LABEL (self->search_status), "Searching…");
  gtk_stack_set_visible_child_name (GTK_STACK (self->left_stack), "results");

  sbv_ldap_browse_search_async (self->conn, base, filter,
                                 NULL, on_search_done, self);
}

/* GtkSearchEntry's "stop-search" (Esc) clears the filter and snaps back to
 * the tree view. */
static void
on_search_stopped (GtkSearchEntry *e, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  gtk_editable_set_text (GTK_EDITABLE (e), "");
  g_clear_pointer (&self->active_filter, g_free);
  g_list_store_remove_all (self->results_store);
  gtk_label_set_text (GTK_LABEL (self->search_status), "");
  gtk_stack_set_visible_child_name (GTK_STACK (self->left_stack), "tree");
}

/* "Permissions…" button beside the DN: shows who can read and change the
 * loaded entry. */
static void
on_permissions_clicked (GtkButton *btn, gpointer user_data)
{
  (void) btn;
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  if (!self->conn || !self->loaded_dn) return;
  GtkWidget *parent = gtk_widget_get_ancestor (GTK_WIDGET (self), GTK_TYPE_WINDOW);
  sbv_security_dialog_show (parent ? GTK_WINDOW (parent) : NULL, self->conn,
                            self->loaded_dn, NULL);
}

/* ── Saved filters ─────────────────────────────────────────────────────── */

static void rebuild_queries (SbvLdapPanel *self);

/* Writes the saved filters to disk. Shows the error in the menu. */
static void
store_queries (SbvLdapPanel *self)
{
  GError *err = NULL;
  if (sbv_queries_save (self->queries_path, self->queries, &err)) {
    gtk_widget_set_visible (self->query_error, FALSE);
    return;
  }
  char *msg = g_strdup_printf ("Couldn't save: %s", err->message);
  gtk_label_set_text (GTK_LABEL (self->query_error), msg);
  gtk_widget_set_visible (self->query_error, TRUE);
  g_free (msg);
  g_error_free (err);
}

/* A saved filter was picked: put it in the box and search. */
static void
on_query_run (GtkButton *btn, gpointer user_data)
{
  SbvLdapPanel *self   = SBV_LDAP_PANEL (user_data);
  const char   *filter = g_object_get_data (G_OBJECT (btn), "sbv-filter");
  gtk_menu_button_popdown (GTK_MENU_BUTTON (self->queries_btn));
  gtk_editable_set_text (GTK_EDITABLE (self->search_entry), filter);
  on_search_activated (GTK_SEARCH_ENTRY (self->search_entry), self);
}

/* A saved filter's bin button: forget it. */
static void
on_query_remove (GtkButton *btn, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  const char   *name = g_object_get_data (G_OBJECT (btn), "sbv-name");
  if (sbv_queries_remove (self->queries, name)) {
    store_queries (self);
    rebuild_queries (self);
  }
}

/* Save is only possible with a name and a filter. */
static void
update_query_save (SbvLdapPanel *self)
{
  const char *name   = gtk_editable_get_text (GTK_EDITABLE (self->query_name));
  const char *filter = gtk_editable_get_text (GTK_EDITABLE (self->search_entry));
  char *n = g_strstrip (g_strdup (name));
  char *f = g_strstrip (g_strdup (filter));
  gtk_widget_set_sensitive (self->query_save, *n && *f);
  gtk_widget_set_tooltip_text (self->query_save,
                               *f ? NULL : "Type a filter in the search box first");
  g_free (n);
  g_free (f);
}

/* Name box changed. */
static void
on_query_name_changed (GtkEditable *e, gpointer user_data)
{
  (void) e;
  update_query_save (SBV_LDAP_PANEL (user_data));
}

/* Save button: store the search box's filter under the typed name. A
 * name already in use gets the new filter. */
static void
on_query_save (GtkWidget *w, gpointer user_data)
{
  (void) w;
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  if (!gtk_widget_get_sensitive (self->query_save)) return;
  char *name   = g_strstrip (g_strdup (gtk_editable_get_text (GTK_EDITABLE (self->query_name))));
  char *filter = g_strstrip (g_strdup (gtk_editable_get_text (GTK_EDITABLE (self->search_entry))));
  sbv_queries_upsert (self->queries, name, filter);
  store_queries (self);
  gtk_editable_set_text (GTK_EDITABLE (self->query_name), "");
  rebuild_queries (self);
  g_free (name);
  g_free (filter);
}

/* Refills the menu's list of saved filters. */
static void
rebuild_queries (SbvLdapPanel *self)
{
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child (self->queries_box)))
    gtk_box_remove (GTK_BOX (self->queries_box), child);

  if (self->queries->len == 0) {
    GtkWidget *none = gtk_label_new ("No saved filters");
    gtk_widget_add_css_class (none, "dim-label");
    gtk_widget_set_margin_top (none, 6);
    gtk_widget_set_margin_bottom (none, 6);
    gtk_box_append (GTK_BOX (self->queries_box), none);
  }
  for (guint i = 0; i < self->queries->len; i++) {
    SbvQuery  *q   = g_ptr_array_index (self->queries, i);
    GtkWidget *row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 2);

    GtkWidget *run = gtk_button_new ();
    GtkWidget *lbl = gtk_label_new (q->name);
    gtk_label_set_xalign (GTK_LABEL (lbl), 0);
    gtk_label_set_ellipsize (GTK_LABEL (lbl), PANGO_ELLIPSIZE_END);
    gtk_button_set_child (GTK_BUTTON (run), lbl);
    gtk_widget_add_css_class (run, "flat");
    gtk_widget_set_hexpand (run, TRUE);
    gtk_widget_set_tooltip_text (run, q->filter);
    g_object_set_data_full (G_OBJECT (run), "sbv-filter", g_strdup (q->filter), g_free);
    g_signal_connect (run, "clicked", G_CALLBACK (on_query_run), self);
    gtk_box_append (GTK_BOX (row), run);

    GtkWidget *del = gtk_button_new_from_icon_name ("user-trash-symbolic");
    gtk_widget_add_css_class (del, "flat");
    gtk_widget_set_tooltip_text (del, "Remove this saved filter");
    g_object_set_data_full (G_OBJECT (del), "sbv-name", g_strdup (q->name), g_free);
    g_signal_connect (del, "clicked", G_CALLBACK (on_query_remove), self);
    gtk_box_append (GTK_BOX (row), del);

    gtk_box_append (GTK_BOX (self->queries_box), row);
  }
  update_query_save (self);
}

/* Menu opened: pick up the current filter and any edits made elsewhere. */
static void
on_queries_shown (GtkPopover *popover, gpointer user_data)
{
  (void) popover;
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  g_ptr_array_unref (self->queries);
  self->queries = sbv_queries_load (self->queries_path);
  gtk_widget_set_visible (self->query_error, FALSE);
  rebuild_queries (self);
}

/* Builds the saved filters menu button and its popover. */
static GtkWidget *
build_queries_button (SbvLdapPanel *self)
{
  self->queries_path = sbv_queries_path ();
  self->queries      = sbv_queries_load (self->queries_path);

  GtkWidget *box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 6);
  gtk_widget_set_size_request (box, 280, -1);

  GtkWidget *title = gtk_label_new ("Saved Filters");
  gtk_label_set_xalign (GTK_LABEL (title), 0);
  gtk_widget_add_css_class (title, "heading");
  gtk_box_append (GTK_BOX (box), title);

  self->queries_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
  GtkWidget *scroll = gtk_scrolled_window_new ();
  gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (scroll),
                                  GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  gtk_scrolled_window_set_propagate_natural_height (GTK_SCROLLED_WINDOW (scroll), TRUE);
  gtk_scrolled_window_set_max_content_height (GTK_SCROLLED_WINDOW (scroll), 300);
  gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (scroll), self->queries_box);
  gtk_box_append (GTK_BOX (box), scroll);

  gtk_box_append (GTK_BOX (box), gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));

  GtkWidget *save_row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
  self->query_name = gtk_entry_new ();
  gtk_entry_set_placeholder_text (GTK_ENTRY (self->query_name), "Name for the current filter");
  gtk_widget_set_hexpand (self->query_name, TRUE);
  g_signal_connect (self->query_name, "changed", G_CALLBACK (on_query_name_changed), self);
  g_signal_connect (self->query_name, "activate", G_CALLBACK (on_query_save), self);
  gtk_box_append (GTK_BOX (save_row), self->query_name);
  self->query_save = gtk_button_new_with_label ("Save");
  g_signal_connect (self->query_save, "clicked", G_CALLBACK (on_query_save), self);
  gtk_box_append (GTK_BOX (save_row), self->query_save);
  gtk_box_append (GTK_BOX (box), save_row);

  self->query_error = gtk_label_new (NULL);
  gtk_label_set_wrap (GTK_LABEL (self->query_error), TRUE);
  gtk_label_set_xalign (GTK_LABEL (self->query_error), 0);
  gtk_widget_add_css_class (self->query_error, "error");
  gtk_widget_set_visible (self->query_error, FALSE);
  gtk_box_append (GTK_BOX (box), self->query_error);

  GtkWidget *popover = gtk_popover_new ();
  gtk_popover_set_child (GTK_POPOVER (popover), box);
  g_signal_connect (popover, "show", G_CALLBACK (on_queries_shown), self);

  self->queries_btn = gtk_menu_button_new ();
  gtk_menu_button_set_icon_name (GTK_MENU_BUTTON (self->queries_btn), "user-bookmarks-symbolic");
  gtk_menu_button_set_popover (GTK_MENU_BUTTON (self->queries_btn), popover);
  gtk_widget_set_tooltip_text (self->queries_btn, "Saved filters");
  return self->queries_btn;
}

/* ── Async: root attrs ─────────────────────────────────────────────────── */

typedef struct {
  SbvLdapPanel *panel;
  SbvLdapNode  *root;
} RootAttrsCtx;

static void
on_root_attrs_loaded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  RootAttrsCtx  *ctx  = user_data;
  SbvConnection *conn = SBV_CONNECTION (source);
  GError        *err  = NULL;

  GHashTable *attrs = sbv_ldap_browse_attrs_finish (conn, result, &err);
  if (attrs) {
    sbv_ldap_node_set_attrs (ctx->root, attrs);
    GObject *sel = gtk_single_selection_get_selected_item (ctx->panel->selection);
    if (sel && GTK_IS_TREE_LIST_ROW (sel)) {
      SbvLdapNode *node = gtk_tree_list_row_get_item (GTK_TREE_LIST_ROW (sel));
      if (node == ctx->root)
        load_node_into_editor (ctx->panel, ctx->root);
      g_object_unref (node);
    }
  } else if (err) {
    g_warning ("Root attrs read failed: %s", err->message);
    g_error_free (err);
  }
  g_free (ctx);
}

/* ── Public load ───────────────────────────────────────────────────────── */

/* Resets the tree to a single root node (the connection's base DN) and
 * fetches its attributes asynchronously. */
void
sbv_ldap_panel_load (SbvLdapPanel *self, SbvConnection *conn)
{
  self->conn = conn;
  const char *base = sbv_connection_get_base_dn (conn);
  if (!base || !*base) {
    gtk_stack_set_visible_child_name (GTK_STACK (self->outer_stack), "empty");
    return;
  }

  /* Reset filter + results state. */
  g_clear_pointer (&self->active_filter, g_free);
  if (self->results_store)
    g_list_store_remove_all (self->results_store);
  gtk_editable_set_text (GTK_EDITABLE (self->search_entry), "");
  gtk_label_set_text (GTK_LABEL (self->search_status), "");
  gtk_stack_set_visible_child_name (GTK_STACK (self->left_stack), "tree");

  g_list_store_remove_all (self->root_store);
  SbvLdapNode *root = sbv_ldap_node_new (base, base);
  g_list_store_append (self->root_store, root);
  gtk_single_selection_set_selected (self->selection, 0);

  RootAttrsCtx *ctx = g_new0 (RootAttrsCtx, 1);
  ctx->panel = self;
  ctx->root  = root;
  sbv_ldap_browse_attrs_async (conn, base, NULL,
                                on_root_attrs_loaded, ctx);

  g_object_unref (root);
  gtk_stack_set_visible_child_name (GTK_STACK (self->outer_stack), "split");
}

/* Re-reads the open entry's attributes from the DC and rebuilds the editor,
 * dropping unsaved edits. The tree and search results are left alone. */
void
sbv_ldap_panel_refresh (SbvLdapPanel *self)
{
  if (!self->conn || !self->loaded_dn) return;
  gtk_widget_set_visible (self->save_error, FALSE);
  sbv_ldap_browse_attrs_async (self->conn, self->loaded_dn, NULL,
                                on_attrs_refreshed_after_save, self);
}

/* ── Paned position ────────────────────────────────────────────────────── */

static void
on_paned_map (GtkWidget *widget, gpointer user_data)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (user_data);
  if (!self->paned_init) {
    int w = gtk_widget_get_width (widget);
    if (w > 0) {
      self->paned_init = TRUE;
      gtk_paned_set_position (GTK_PANED (widget), 320);
    }
  }
}

/* ── GObject lifecycle ─────────────────────────────────────────────────── */

static void
sbv_ldap_panel_finalize (GObject *object)
{
  SbvLdapPanel *self = SBV_LDAP_PANEL (object);
  g_clear_object (&self->tree_model);
  g_clear_object (&self->root_store);
  g_clear_object (&self->results_store);
  g_clear_pointer (&self->loaded_dn, g_free);
  g_clear_pointer (&self->active_filter, g_free);
  g_clear_pointer (&self->loaded_attrs, g_hash_table_unref);
  g_clear_pointer (&self->queries, g_ptr_array_unref);
  g_clear_pointer (&self->queries_path, g_free);
  if (self->attr_rows) g_ptr_array_unref (self->attr_rows);
  G_OBJECT_CLASS (sbv_ldap_panel_parent_class)->finalize (object);
}

static void sbv_ldap_panel_class_init (SbvLdapPanelClass *klass)
{
  G_OBJECT_CLASS (klass)->finalize = sbv_ldap_panel_finalize;
}

static void
sbv_ldap_panel_init (SbvLdapPanel *self)
{
  gtk_orientable_set_orientation (GTK_ORIENTABLE (self), GTK_ORIENTATION_VERTICAL);
  gtk_widget_set_vexpand (GTK_WIDGET (self), TRUE);

  self->attr_rows = g_ptr_array_new_with_free_func ((GDestroyNotify) attr_row_free);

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
                                    "view-list-bullet-symbolic");
    adw_status_page_set_title (ADW_STATUS_PAGE (empty), "No Base DN");
    adw_status_page_set_description (ADW_STATUS_PAGE (empty),
      "The active connection has no base DN configured.");
    gtk_stack_add_named (GTK_STACK (self->outer_stack), empty, "empty");
  }

  /* Split: search + tree/results on left, editor on right */
  {
    self->paned = gtk_paned_new (GTK_ORIENTATION_HORIZONTAL);
    g_signal_connect (self->paned, "map", G_CALLBACK (on_paned_map), self);

    /* ── Left side ── */
    GtkWidget *left_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);

    /* Search entry */
    GtkWidget *search_bar = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top    (search_bar, 6);
    gtk_widget_set_margin_bottom (search_bar, 6);
    gtk_widget_set_margin_start  (search_bar, 8);
    gtk_widget_set_margin_end    (search_bar, 8);

    self->search_entry = gtk_search_entry_new ();
    gtk_widget_add_css_class (self->search_entry, "monospace");
    gtk_widget_set_tooltip_text (self->search_entry,
      "LDAP filter — e.g. (sAMAccountName=alice). Press Enter to search; Esc to clear.");
    g_signal_connect (self->search_entry, "activate",
                      G_CALLBACK (on_search_activated), self);
    g_signal_connect (self->search_entry, "stop-search",
                      G_CALLBACK (on_search_stopped), self);
    {
      GtkWidget *entry_row = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
      gtk_widget_set_hexpand (self->search_entry, TRUE);
      gtk_box_append (GTK_BOX (entry_row), self->search_entry);
      gtk_box_append (GTK_BOX (entry_row), build_queries_button (self));
      gtk_box_append (GTK_BOX (search_bar), entry_row);
    }

    self->search_status = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->search_status), 0);
    gtk_widget_add_css_class (self->search_status, "dim-label");
    gtk_widget_add_css_class (self->search_status, "caption");
    gtk_box_append (GTK_BOX (search_bar), self->search_status);

    gtk_box_append (GTK_BOX (left_box), search_bar);
    gtk_box_append (GTK_BOX (left_box),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));

    /* Tree/results stack */
    self->left_stack = gtk_stack_new ();
    gtk_widget_set_vexpand (self->left_stack, TRUE);

    /* Tree page */
    self->root_store = g_list_store_new (SBV_TYPE_LDAP_NODE);
    /* The tree model takes ownership of its root. Keep our own reference
     * so finalize can release root_store safely. */
    self->tree_model = gtk_tree_list_model_new (g_object_ref (G_LIST_MODEL (self->root_store)),
                                                  FALSE, FALSE,
                                                  create_child_model,
                                                  self, NULL);
    self->selection = GTK_SINGLE_SELECTION (
      gtk_single_selection_new (G_LIST_MODEL (self->tree_model)));
    g_object_ref (self->tree_model);

    GtkListItemFactory *factory = gtk_signal_list_item_factory_new ();
    g_signal_connect (factory, "setup", G_CALLBACK (setup_row), NULL);
    g_signal_connect (factory, "bind",  G_CALLBACK (bind_row),  NULL);
    self->tree_view = gtk_list_view_new (GTK_SELECTION_MODEL (self->selection),
                                          factory);
    gtk_widget_add_css_class (self->tree_view, "navigation-sidebar");
    g_signal_connect (self->selection, "selection-changed",
                      G_CALLBACK (on_tree_selection_changed), self);

    GtkWidget *tree_scroll = gtk_scrolled_window_new ();
    gtk_widget_set_vexpand (tree_scroll, TRUE);
    gtk_widget_set_size_request (tree_scroll, 280, -1);
    gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (tree_scroll),
                                    self->tree_view);
    gtk_stack_add_named (GTK_STACK (self->left_stack), tree_scroll, "tree");

    /* Results page (flat list) */
    self->results_store = g_list_store_new (SBV_TYPE_LDAP_NODE);
    self->results_selection = GTK_SINGLE_SELECTION (
      gtk_single_selection_new (G_LIST_MODEL (self->results_store)));
    g_object_ref (self->results_store);
    gtk_single_selection_set_autoselect (self->results_selection, FALSE);
    gtk_single_selection_set_can_unselect (self->results_selection, TRUE);

    GtkListItemFactory *flat_factory = gtk_signal_list_item_factory_new ();
    g_signal_connect (flat_factory, "setup", G_CALLBACK (setup_flat_row), NULL);
    g_signal_connect (flat_factory, "bind",  G_CALLBACK (bind_flat_row),  NULL);
    self->results_view = gtk_list_view_new (
      GTK_SELECTION_MODEL (self->results_selection), flat_factory);
    gtk_widget_add_css_class (self->results_view, "navigation-sidebar");
    g_signal_connect (self->results_selection, "selection-changed",
                      G_CALLBACK (on_results_selection_changed), self);

    GtkWidget *results_scroll = gtk_scrolled_window_new ();
    gtk_widget_set_vexpand (results_scroll, TRUE);
    gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (results_scroll),
                                    self->results_view);
    gtk_stack_add_named (GTK_STACK (self->left_stack), results_scroll, "results");

    gtk_box_append (GTK_BOX (left_box), self->left_stack);
    gtk_paned_set_start_child (GTK_PANED (self->paned), left_box);

    /* ── Right side: editor pane ── */
    self->detail_stack = gtk_stack_new ();
    gtk_widget_set_hexpand (self->detail_stack, TRUE);

    GtkWidget *none_page = adw_status_page_new ();
    adw_status_page_set_title (ADW_STATUS_PAGE (none_page), "Select an Entry");
    adw_status_page_set_icon_name (ADW_STATUS_PAGE (none_page),
                                    "view-list-bullet-symbolic");
    gtk_stack_add_named (GTK_STACK (self->detail_stack), none_page, "none");

    GtkWidget *detail_scroll = gtk_scrolled_window_new ();
    gtk_widget_set_vexpand (detail_scroll, TRUE);
    gtk_scrolled_window_set_policy (GTK_SCROLLED_WINDOW (detail_scroll),
                                    GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);

    GtkWidget *detail_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_top    (detail_box, 16);
    gtk_widget_set_margin_bottom (detail_box, 16);
    gtk_widget_set_margin_start  (detail_box, 16);
    gtk_widget_set_margin_end    (detail_box, 16);

    {
      GtkWidget *hdr = gtk_label_new ("Distinguished Name");
      gtk_label_set_xalign (GTK_LABEL (hdr), 0);
      gtk_widget_add_css_class (hdr, "heading");
      gtk_box_append (GTK_BOX (detail_box), hdr);
    }

    self->detail_dn = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->detail_dn), 0);
    gtk_label_set_selectable (GTK_LABEL (self->detail_dn), TRUE);
    gtk_label_set_ellipsize (GTK_LABEL (self->detail_dn), PANGO_ELLIPSIZE_MIDDLE);
    gtk_widget_add_css_class (self->detail_dn, "monospace");
    {
      GtkWidget *dn_box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 8);
      gtk_widget_set_hexpand (self->detail_dn, TRUE);
      gtk_box_append (GTK_BOX (dn_box), self->detail_dn);
      GtkWidget *perm_btn = gtk_button_new_with_label ("Permissions…");
      gtk_widget_set_tooltip_text (perm_btn, "Show who can read and change this entry");
      g_signal_connect (perm_btn, "clicked", G_CALLBACK (on_permissions_clicked), self);
      gtk_box_append (GTK_BOX (dn_box), perm_btn);
      gtk_box_append (GTK_BOX (detail_box), dn_box);
    }

    gtk_box_append (GTK_BOX (detail_box),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));

    {
      GtkWidget *hdr = gtk_label_new ("LDAP Attributes");
      gtk_label_set_xalign (GTK_LABEL (hdr), 0);
      gtk_widget_add_css_class (hdr, "heading");
      gtk_widget_set_margin_top (hdr, 8);
      gtk_box_append (GTK_BOX (detail_box), hdr);
    }

    self->attrs_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_append (GTK_BOX (detail_box), self->attrs_box);

    /* Add-attribute row */
    GtkWidget *add_box = gtk_box_new (GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_top (add_box, 8);
    self->new_attr_btn = gtk_button_new_with_label ("Add attribute");
    gtk_widget_add_css_class (self->new_attr_btn, "flat");
    g_signal_connect (self->new_attr_btn, "clicked",
                      G_CALLBACK (on_new_attr_clicked), self);
    gtk_box_append (GTK_BOX (add_box), self->new_attr_btn);
    gtk_box_append (GTK_BOX (detail_box), add_box);
    /* These are kept on the struct to satisfy initializers, but the row is
     * built lazily by on_new_attr_clicked. */
    self->new_attr_name  = NULL;
    self->new_attr_value = NULL;

    /* Save button + error */
    gtk_box_append (GTK_BOX (detail_box),
                    gtk_separator_new (GTK_ORIENTATION_HORIZONTAL));
    GtkWidget *save_box = gtk_box_new (GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_margin_top (save_box, 8);
    self->save_btn = gtk_button_new_with_label ("Save Changes");
    gtk_widget_add_css_class (self->save_btn, "suggested-action");
    gtk_widget_set_halign (self->save_btn, GTK_ALIGN_START);
    gtk_widget_set_sensitive (self->save_btn, FALSE);
    g_signal_connect (self->save_btn, "clicked",
                      G_CALLBACK (on_save_clicked), self);
    gtk_box_append (GTK_BOX (save_box), self->save_btn);

    self->save_error = gtk_label_new ("");
    gtk_label_set_xalign (GTK_LABEL (self->save_error), 0);
    gtk_label_set_wrap (GTK_LABEL (self->save_error), TRUE);
    gtk_widget_add_css_class (self->save_error, "error");
    gtk_widget_set_visible (self->save_error, FALSE);
    gtk_box_append (GTK_BOX (save_box), self->save_error);
    gtk_box_append (GTK_BOX (detail_box), save_box);

    gtk_scrolled_window_set_child (GTK_SCROLLED_WINDOW (detail_scroll),
                                    detail_box);
    gtk_stack_add_named (GTK_STACK (self->detail_stack), detail_scroll, "detail");

    gtk_paned_set_end_child (GTK_PANED (self->paned), self->detail_stack);
    gtk_stack_add_named (GTK_STACK (self->outer_stack), self->paned, "split");
  }

  gtk_box_append (GTK_BOX (self), self->outer_stack);
}

/* Public constructor. */
GtkWidget *
sbv_ldap_panel_new (void)
{
  return g_object_new (SBV_TYPE_LDAP_PANEL, NULL);
}
