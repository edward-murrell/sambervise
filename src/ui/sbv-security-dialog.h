#pragma once

#include <gtk/gtk.h>
#include "../backend/sbv-connection.h"

G_BEGIN_DECLS

/* Shows a window with the permissions on the object at `dn`: its owner,
 * whether it takes permissions from its parent, and each entry in its
 * DACL. Entries set on the object and inherited entries are listed
 * apart. `label` names the object in the prompt, e.g. "alice". The view
 * is read-only. */
void sbv_security_dialog_show (GtkWindow     *parent,
                               SbvConnection *conn,
                               const char    *dn,
                               const char    *label);

G_END_DECLS
