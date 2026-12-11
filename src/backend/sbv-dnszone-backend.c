#include "sbv-dnszone-backend.h"
#include "sbv-dn.h"
#include "../sbv-error.h"

#include <ldap.h>
#include <lber.h>
#include <string.h>

/* ── Types ──────────────────────────────────────────────────────────────── */

void
sbv_dns_zone_free (SbvDnsZone *zone)
{
  if (!zone) return;
  g_free (zone->name);
  g_free (zone->dn);
  g_free (zone->partition);
  g_free (zone);
}

void
sbv_dns_entry_free (SbvDnsEntry *entry)
{
  if (!entry) return;
  g_free (entry->name);
  g_free (entry->dn);
  sbv_dns_record_free (entry->record);
  g_free (entry);
}

/* ── Helpers (caller holds the LDAP lock) ───────────────────────────────── */

/* Returns the first value of `attr` on `entry`. Caller frees. */
static char *
first_value (LDAP *ld, LDAPMessage *entry, const char *attr)
{
  struct berval **bv  = ldap_get_values_len (ld, entry, attr);
  char           *out = (bv && bv[0]) ? g_strndup (bv[0]->bv_val, bv[0]->bv_len) : NULL;
  ldap_value_free_len (bv);
  return out;
}

/* TRUE when the entry's dNSTombstoned is TRUE. */
static gboolean
is_tombstoned (LDAP *ld, LDAPMessage *entry)
{
  char    *v = first_value (ld, entry, "dNSTombstoned");
  gboolean t = v && g_ascii_strcasecmp (v, "TRUE") == 0;
  g_free (v);
  return t;
}

/* Builds a GError from an LDAP result, adding the DC's diagnostic. */
static GError *
ldap_error (LDAP *ld, int rc, const char *what)
{
  const char *hint = NULL;
  switch (rc) {
    case LDAP_NO_SUCH_ATTRIBUTE:
    case LDAP_NO_SUCH_OBJECT:
      hint = "The record changed on the DC. Refresh and try again.";
      break;
    case LDAP_TYPE_OR_VALUE_EXISTS:
      hint = "That record already exists.";
      break;
    case LDAP_INSUFFICIENT_ACCESS:
      hint = "Access denied.";
      break;
    default:
      break;
  }
  char   *diag = NULL;
  ldap_get_option (ld, LDAP_OPT_DIAGNOSTIC_MESSAGE, &diag);
  GError *err  = g_error_new (SBV_ERROR, SBV_ERROR_LDAP, "%s: %s%s%s%s", what,
                              hint ? hint : ldap_err2string (rc),
                              diag && *diag ? " (" : "",
                              diag && *diag ? diag : "",
                              diag && *diag ? ")" : "");
  if (diag) ldap_memfree (diag);
  return err;
}

/* Reads the node at `dn`. Returns LDAP_SUCCESS with `*records` set to a
 * GPtrArray of berval copies (as GBytes) of its dnsRecord values and
 * `*tombstoned` set, or LDAP_NO_SUCH_OBJECT. */
static int
read_node (LDAP *ld, const char *dn, GPtrArray **records, gboolean *tombstoned)
{
  char          *attrs[] = { (char *) "dnsRecord", (char *) "dNSTombstoned", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;

  *records    = NULL;
  *tombstoned = FALSE;
  int rc = ldap_search_ext_s (ld, dn, LDAP_SCOPE_BASE, "(objectClass=*)",
                              attrs, 0, NULL, NULL, &tv, 1, &res);
  if (rc != LDAP_SUCCESS) {
    if (res) ldap_msgfree (res);
    return rc;
  }
  LDAPMessage *entry = ldap_first_entry (ld, res);
  if (!entry) {
    ldap_msgfree (res);
    return LDAP_NO_SUCH_OBJECT;
  }

  *tombstoned = is_tombstoned (ld, entry);
  *records    = g_ptr_array_new_with_free_func ((GDestroyNotify) g_bytes_unref);
  struct berval **bv = ldap_get_values_len (ld, entry, "dnsRecord");
  for (int i = 0; bv && bv[i]; i++)
    g_ptr_array_add (*records, g_bytes_new (bv[i]->bv_val, bv[i]->bv_len));
  ldap_value_free_len (bv);
  ldap_msgfree (res);
  return LDAP_SUCCESS;
}

/* Finds the zone's SOA value on its "@" node. Returns a new ref, or NULL
 * when the zone has no well-formed SOA. */
static GBytes *
read_soa (LDAP *ld, const char *zone_dn)
{
  char      *apex = sbv_dn_build ("DC", "@", zone_dn);
  GPtrArray *recs = NULL;
  gboolean   tomb = FALSE;
  GBytes    *soa  = NULL;

  if (read_node (ld, apex, &recs, &tomb) == LDAP_SUCCESS) {
    for (guint i = 0; i < recs->len && !soa; i++) {
      GBytes       *b   = g_ptr_array_index (recs, i);
      gsize         len = 0;
      const guint8 *d   = g_bytes_get_data (b, &len);
      /* Only trust it if the whole record decodes, which checks the
       * layout before the serial is rewritten. */
      SbvDnsRecord *r = sbv_dns_record_parse (d, len);
      if (r && r->type == SBV_DNS_TYPE_SOA) soa = g_bytes_ref (b);
      sbv_dns_record_free (r);
    }
  }
  if (recs) g_ptr_array_unref (recs);
  g_free (apex);
  return soa;
}

/* Replaces the zone's SOA with one whose serial is `serial`. A failure
 * is only logged, since the record change itself has worked. */
static void
write_soa (LDAP *ld, const char *zone_dn, GBytes *old_soa, guint32 serial)
{
  GBytes *new_soa = sbv_dns_soa_with_serial (old_soa, serial);
  if (!new_soa) return;

  gsize          old_len = 0, new_len = 0;
  const guint8  *old_d   = g_bytes_get_data (old_soa, &old_len);
  const guint8  *new_d   = g_bytes_get_data (new_soa, &new_len);
  struct berval  old_bv  = { old_len, (char *) old_d };
  struct berval  new_bv  = { new_len, (char *) new_d };
  struct berval *old_v[] = { &old_bv, NULL };
  struct berval *new_v[] = { &new_bv, NULL };
  LDAPMod del = { LDAP_MOD_DELETE | LDAP_MOD_BVALUES, (char *) "dnsRecord", { .modv_bvals = old_v } };
  LDAPMod add = { LDAP_MOD_ADD    | LDAP_MOD_BVALUES, (char *) "dnsRecord", { .modv_bvals = new_v } };
  LDAPMod *mods[] = { &del, &add, NULL };

  char *apex = sbv_dn_build ("DC", "@", zone_dn);
  int   rc   = ldap_modify_ext_s (ld, apex, mods, NULL, NULL);
  if (rc != LDAP_SUCCESS)
    g_warning ("Couldn't raise the SOA serial of %s: %s", zone_dn, ldap_err2string (rc));
  g_free (apex);
  g_bytes_unref (new_soa);
}

/* ── Zones ──────────────────────────────────────────────────────────────── */

/* Adds the zones found one level under `container` to `zones`. A missing
 * container is skipped. */
static void
collect_zones (LDAP *ld, const char *container, const char *partition,
               GPtrArray *zones)
{
  char          *attrs[] = { (char *) "dc", (char *) "dNSProperty", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;

  int rc = ldap_search_ext_s (ld, container, LDAP_SCOPE_ONELEVEL,
                              "(objectClass=dnsZone)", attrs, 0,
                              NULL, NULL, &tv, 0, &res);
  if (rc == LDAP_SUCCESS) {
    for (LDAPMessage *e = ldap_first_entry (ld, res); e; e = ldap_next_entry (ld, e)) {
      char *name = first_value (ld, e, "dc");
      if (!name || g_str_has_prefix (name, "..")
          || g_ascii_strcasecmp (name, "RootDNSServers") == 0) {
        g_free (name);
        continue;
      }
      char *dn = ldap_get_dn (ld, e);
      SbvDnsZone *z = g_new0 (SbvDnsZone, 1);
      z->name      = name;
      z->dn        = g_strdup (dn);
      z->partition = g_strdup (partition);
      ldap_memfree (dn);
      struct berval **pv = ldap_get_values_len (ld, e, "dNSProperty");
      for (int i = 0; pv && pv[i]; i++) {
        guint32 id, v;
        if (!sbv_dns_prop_dword ((const guint8 *) pv[i]->bv_val, pv[i]->bv_len, &id, &v))
          continue;
        if (id == SBV_DNS_PROP_AGING)     z->aging = v != 0;
        if (id == SBV_DNS_PROP_NOREFRESH) z->norefresh_hours = v;
        if (id == SBV_DNS_PROP_REFRESH)   z->refresh_hours = v;
      }
      ldap_value_free_len (pv);
      g_ptr_array_add (zones, z);
    }
  }
  if (res) ldap_msgfree (res);
}

/* Sorts forward zones before reverse ones, then by name. */
static gint
zone_cmp (gconstpointer a, gconstpointer b)
{
  const SbvDnsZone *za = *(SbvDnsZone * const *) a;
  const SbvDnsZone *zb = *(SbvDnsZone * const *) b;
  gboolean ra = g_str_has_suffix (za->name, ".arpa");
  gboolean rb = g_str_has_suffix (zb->name, ".arpa");
  if (ra != rb) return ra ? 1 : -1;
  return g_ascii_strcasecmp (za->name, zb->name);
}

/* Reads the forest root DN and the DC's own host name from the root
 * DSE. Either falls back: the forest to `base`, the host to NULL. */
static void
read_root_dse (LDAP *ld, const char *base, char **forest, char **host)
{
  char          *attrs[] = { (char *) "rootDomainNamingContext",
                             (char *) "dnsHostName", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;

  *forest = NULL;
  *host   = NULL;
  if (ldap_search_ext_s (ld, "", LDAP_SCOPE_BASE, "(objectClass=*)", attrs, 0,
                         NULL, NULL, &tv, 1, &res) == LDAP_SUCCESS) {
    LDAPMessage *e = ldap_first_entry (ld, res);
    if (e) {
      *forest = first_value (ld, e, "rootDomainNamingContext");
      *host   = first_value (ld, e, "dnsHostName");
    }
  }
  if (res) ldap_msgfree (res);
  if (!*forest) *forest = g_strdup (base);
}

/* Returns the MicrosoftDNS container DN for a partition name. Caller
 * frees. */
static char *
zone_container (const char *partition, const char *base, const char *forest)
{
  if (g_strcmp0 (partition, "Forest") == 0)
    return g_strdup_printf ("CN=MicrosoftDNS,DC=ForestDnsZones,%s", forest);
  if (g_strcmp0 (partition, "Legacy") == 0)
    return g_strdup_printf ("CN=MicrosoftDNS,CN=System,%s", base);
  return g_strdup_printf ("CN=MicrosoftDNS,DC=DomainDnsZones,%s", base);
}

/* TRUE for the zones AD itself needs: the domain's own zone and
 * _msdcs.<forest>. */
static gboolean
is_ad_zone (const char *name, const char *base, const char *forest)
{
  char    *domain = sbv_dn_domain_name (base);
  char    *fdns   = sbv_dn_domain_name (forest);
  char    *msdcs  = g_strconcat ("_msdcs.", fdns, NULL);
  gboolean ad     = g_ascii_strcasecmp (name, domain) == 0
                 || g_ascii_strcasecmp (name, msdcs) == 0;
  g_free (domain);
  g_free (fdns);
  g_free (msdcs);
  return ad;
}

/* Lists the zones in all three places, sorted. */
static GPtrArray *
list_all_zones (LDAP *ld, const char *base, const char *forest)
{
  static const char *parts[] = { "Domain", "Forest", "Legacy" };
  GPtrArray *zones = g_ptr_array_new_with_free_func ((GDestroyNotify) sbv_dns_zone_free);
  for (guint i = 0; i < G_N_ELEMENTS (parts); i++) {
    char *c = zone_container (parts[i], base, forest);
    collect_zones (ld, c, parts[i], zones);
    g_free (c);
  }
  for (guint i = 0; i < zones->len; i++) {
    SbvDnsZone *z = g_ptr_array_index (zones, i);
    z->ad_zone = is_ad_zone (z->name, base, forest);
  }
  g_ptr_array_sort (zones, zone_cmp);
  return zones;
}

/* Worker: reads the forest root from the root DSE, then lists zones in
 * all three places. Runs on a GTask thread. */
static void
zones_thread (GTask *task, gpointer source, gpointer task_data,
              GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  (void) task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  const char *base   = sbv_connection_get_base_dn (conn);
  char       *forest = NULL;
  char       *host   = NULL;
  read_root_dse (ld, base, &forest, &host);
  GPtrArray  *zones  = list_all_zones (ld, base, forest);
  sbv_connection_release_ldap (conn);

  g_free (forest);
  g_free (host);
  g_task_return_pointer (task, zones, (GDestroyNotify) g_ptr_array_unref);
}

void
sbv_dns_zones_list_async (SbvConnection *conn, GCancellable *cancellable,
                          GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_run_in_thread (task, zones_thread);
  g_object_unref (task);
}

GPtrArray *
sbv_dns_zones_list_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}

/* ── Address check for computers ────────────────────────────────────────── */

#define DNS_TYPE_A    1
#define DNS_TYPE_AAAA 28
#define HOSTS_PER_SEARCH 50

/* TRUE when a dnsNode entry holds a live A or AAAA record. */
static gboolean
node_has_address (LDAP *ld, LDAPMessage *entry)
{
  struct berval **tomb = ldap_get_values_len (ld, entry, "dNSTombstoned");
  gboolean dead = tomb && tomb[0] && g_ascii_strncasecmp (tomb[0]->bv_val, "TRUE", 4) == 0;
  ldap_value_free_len (tomb);
  if (dead) return FALSE;

  gboolean        found = FALSE;
  struct berval **bv    = ldap_get_values_len (ld, entry, "dnsRecord");
  for (int i = 0; bv && bv[i] && !found; i++) {
    SbvDnsRecord *r = sbv_dns_record_parse ((const guint8 *) bv[i]->bv_val, bv[i]->bv_len);
    if (r && (r->type == DNS_TYPE_A || r->type == DNS_TYPE_AAAA)) found = TRUE;
    sbv_dns_record_free (r);
  }
  ldap_value_free_len (bv);
  return found;
}

/* Searches one zone for the relative names in `rel` and adds the matching
 * full names from `full` (same order) to `out` when the node has an
 * address. Batches names so filters stay short. */
static void
check_zone_hosts (LDAP *ld, const char *zone_dn, GPtrArray *rel, GPtrArray *full,
                  GHashTable *out)
{
  for (guint start = 0; start < rel->len; start += HOSTS_PER_SEARCH) {
    GString *filter = g_string_new ("(&(objectClass=dnsNode)(|");
    for (guint i = start; i < rel->len && i < start + HOSTS_PER_SEARCH; i++) {
      char *esc = sbv_ldap_filter_escape (g_ptr_array_index (rel, i));
      g_string_append_printf (filter, "(name=%s)", esc);
      g_free (esc);
    }
    g_string_append (filter, "))");

    char          *attrs[] = { (char *) "name", (char *) "dnsRecord",
                               (char *) "dNSTombstoned", NULL };
    struct timeval tv      = { 30, 0 };
    LDAPMessage   *result  = NULL;
    int rc = ldap_search_ext_s (ld, zone_dn, LDAP_SCOPE_ONELEVEL, filter->str,
                                 attrs, 0, NULL, NULL, &tv, LDAP_NO_LIMIT, &result);
    for (LDAPMessage *e = rc == LDAP_SUCCESS ? ldap_first_entry (ld, result) : NULL;
         e; e = ldap_next_entry (ld, e)) {
      struct berval **nv = ldap_get_values_len (ld, e, "name");
      if (nv && nv[0] && node_has_address (ld, e)) {
        for (guint i = 0; i < rel->len; i++)
          if (g_ascii_strncasecmp (g_ptr_array_index (rel, i), nv[0]->bv_val, nv[0]->bv_len) == 0 &&
              strlen (g_ptr_array_index (rel, i)) == nv[0]->bv_len)
            g_hash_table_add (out, g_strdup (g_ptr_array_index (full, i)));
      }
      ldap_value_free_len (nv);
    }
    if (result) ldap_msgfree (result);
    g_string_free (filter, TRUE);
  }
}

GHashTable *
sbv_dns_hosts_with_address_locked (LDAP *ld, const char *base,
                                   const char * const *hosts)
{
  GHashTable *out = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  if (!hosts || !hosts[0]) return out;

  char *forest = NULL, *host = NULL;
  read_root_dse (ld, base, &forest, &host);
  GPtrArray *zones = list_all_zones (ld, base, forest);
  g_free (forest);
  g_free (host);

  /* Per zone: relative names and the full names they came from. */
  GPtrArray **rel  = g_new0 (GPtrArray *, zones->len);
  GPtrArray **full = g_new0 (GPtrArray *, zones->len);

  for (guint h = 0; hosts[h]; h++) {
    char *name = g_ascii_strdown (hosts[h], -1);
    gsize n    = strlen (name);
    if (n && name[n - 1] == '.') name[--n] = '\0';

    gint  best = -1;
    gsize best_len = 0;
    for (guint z = 0; z < zones->len; z++) {
      const char *zn = ((SbvDnsZone *) g_ptr_array_index (zones, z))->name;
      gsize zl = strlen (zn);
      if (zl < n && zl > best_len && name[n - zl - 1] == '.' &&
          g_ascii_strcasecmp (name + n - zl, zn) == 0) {
        best = z;
        best_len = zl;
      }
    }
    if (best >= 0) {
      if (!rel[best]) {
        rel[best]  = g_ptr_array_new_with_free_func (g_free);
        full[best] = g_ptr_array_new_with_free_func (g_free);
      }
      g_ptr_array_add (rel[best], g_strndup (name, n - best_len - 1));
      g_ptr_array_add (full[best], g_strdup (name));
    }
    g_free (name);
  }

  for (guint z = 0; z < zones->len; z++) {
    if (!rel[z]) continue;
    check_zone_hosts (ld, ((SbvDnsZone *) g_ptr_array_index (zones, z))->dn,
                      rel[z], full[z], out);
    g_ptr_array_unref (rel[z]);
    g_ptr_array_unref (full[z]);
  }
  g_free (rel);
  g_free (full);
  g_ptr_array_unref (zones);
  return out;
}

/* ── Zone create and delete ─────────────────────────────────────────────── */

#define TREE_DELETE_OID "1.2.840.113556.1.4.805"

/* The dNSProperty values samba-tool's zonecreate writes (MS-DNSP 2.3.2.1):
 * a primary zone, secure updates only, aging off with 168-hour refresh
 * and no-refresh intervals. Each is a 20-byte header, then the data. */
static const guint8 PROP_TYPE[]      = { 4,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x01,0,0,0, 1,0,0,0, 0,0,0,0 };
static const guint8 PROP_UPDATE[]    = { 1,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x02,0,0,0, 2, 0,0,0,0 };
static const guint8 PROP_SECURE[]    = { 8,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x08,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0 };
static const guint8 PROP_NOREFRESH[] = { 4,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x10,0,0,0, 168,0,0,0, 0,0,0,0 };
static const guint8 PROP_REFRESH[]   = { 4,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x20,0,0,0, 168,0,0,0, 0,0,0,0 };
static const guint8 PROP_AGING[]     = { 4,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x40,0,0,0, 0,0,0,0, 0,0,0,0 };
static const guint8 PROP_0x12[]      = { 4,0,0,0, 0,0,0,0, 0,0,0,0, 1,0,0,0, 0x12,0,0,0, 0,0,0,0, 0,0,0,0 };

typedef struct {
  char *name;        /* create */
  char *partition;   /* create */
  char *zone_dn;     /* delete */
} ZoneOp;

/* Frees a zone operation payload. */
static void
zone_op_free (ZoneOp *op)
{
  g_free (op->name);
  g_free (op->partition);
  g_free (op->zone_dn);
  g_free (op);
}

/* Deletes `dn` and everything under it. Returns an LDAP result code. */
static int
tree_delete (LDAP *ld, const char *dn)
{
  LDAPControl  ctrl    = { (char *) TREE_DELETE_OID, { 0, NULL }, 1 };
  LDAPControl *ctrls[] = { &ctrl, NULL };
  return ldap_delete_ext_s (ld, dn, ctrls, NULL);
}

/* Adds the dnsZone object at `zone_dn`. */
static int
add_zone_object (LDAP *ld, const char *zone_dn)
{
  static const struct { const guint8 *d; gsize n; } props[] = {
    { PROP_TYPE,      sizeof PROP_TYPE },
    { PROP_UPDATE,    sizeof PROP_UPDATE },
    { PROP_SECURE,    sizeof PROP_SECURE },
    { PROP_NOREFRESH, sizeof PROP_NOREFRESH },
    { PROP_REFRESH,   sizeof PROP_REFRESH },
    { PROP_AGING,     sizeof PROP_AGING },
    { PROP_0x12,      sizeof PROP_0x12 },
  };
  struct berval  bv[G_N_ELEMENTS (props)];
  struct berval *bvp[G_N_ELEMENTS (props) + 1];
  for (guint i = 0; i < G_N_ELEMENTS (props); i++) {
    bv[i].bv_len = props[i].n;
    bv[i].bv_val = (char *) props[i].d;
    bvp[i]       = &bv[i];
  }
  bvp[G_N_ELEMENTS (props)] = NULL;

  char    *oc[]   = { (char *) "top", (char *) "dnsZone", NULL };
  LDAPMod  oc_mod = { LDAP_MOD_ADD, (char *) "objectClass", { .modv_strvals = oc } };
  LDAPMod  pr_mod = { LDAP_MOD_ADD | LDAP_MOD_BVALUES, (char *) "dNSProperty",
                      { .modv_bvals = bvp } };
  LDAPMod *mods[] = { &oc_mod, &pr_mod, NULL };
  return ldap_add_ext_s (ld, zone_dn, mods, NULL, NULL);
}

/* Adds the zone's "@" node holding its SOA and NS records. The DC's
 * host name is the primary server and the NS, and hostmaster at the
 * DC's domain is the contact, as samba-tool does. */
static int
add_apex (LDAP *ld, const char *zone_dn, const char *host)
{
  const char *dot    = strchr (host, '.');
  char       *rname  = g_strconcat ("hostmaster.", dot ? dot + 1 : host, NULL);
  GBytes     *soa    = sbv_dns_soa_build (host, rname, 1, 900, 600, 86400, 3600, 3600);
  GBytes     *ns     = sbv_dns_record_build (SBV_DNS_TYPE_NS, host, 3600, 1, NULL);
  g_free (rname);
  if (!ns) {
    g_bytes_unref (soa);
    return LDAP_PARAM_ERROR;
  }

  gsize          sl = 0, nl = 0;
  const guint8  *sd = g_bytes_get_data (soa, &sl);
  const guint8  *nd = g_bytes_get_data (ns, &nl);
  struct berval  sbv = { sl, (char *) sd };
  struct berval  nbv = { nl, (char *) nd };
  struct berval *vals[] = { &sbv, &nbv, NULL };

  char    *oc[]   = { (char *) "top", (char *) "dnsNode", NULL };
  LDAPMod  oc_mod = { LDAP_MOD_ADD, (char *) "objectClass", { .modv_strvals = oc } };
  LDAPMod  rec    = { LDAP_MOD_ADD | LDAP_MOD_BVALUES, (char *) "dnsRecord",
                      { .modv_bvals = vals } };
  LDAPMod *mods[] = { &oc_mod, &rec, NULL };

  char *apex = sbv_dn_build ("DC", "@", zone_dn);
  int   rc   = ldap_add_ext_s (ld, apex, mods, NULL, NULL);
  g_free (apex);
  g_bytes_unref (soa);
  g_bytes_unref (ns);
  return rc;
}

/* Creates the zone. Removes the zone object again if its "@" node
 * can't be added. */
static GError *
zone_create (LDAP *ld, const char *base, ZoneOp *op)
{
  char      *forest = NULL;
  char      *host   = NULL;
  GError    *err    = NULL;
  read_root_dse (ld, base, &forest, &host);

  GPtrArray *zones = list_all_zones (ld, base, forest);
  for (guint i = 0; i < zones->len && !err; i++) {
    SbvDnsZone *z = g_ptr_array_index (zones, i);
    if (g_ascii_strcasecmp (z->name, op->name) == 0)
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                         "The zone %s already exists in the %s partition.",
                         z->name, z->partition);
  }
  g_ptr_array_unref (zones);
  if (!err && !host)
    err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                       "Couldn't read the DC's host name for the zone's NS record.");

  if (!err) {
    char *container = zone_container (op->partition, base, forest);
    char *zone_dn   = sbv_dn_build ("DC", op->name, container);
    int   rc        = add_zone_object (ld, zone_dn);
    if (rc != LDAP_SUCCESS) {
      err = ldap_error (ld, rc, "Couldn't create the zone");
    } else if ((rc = add_apex (ld, zone_dn, host)) != LDAP_SUCCESS) {
      err = ldap_error (ld, rc, "Couldn't add the zone's SOA and NS records");
      tree_delete (ld, zone_dn);
    }
    g_free (zone_dn);
    g_free (container);
  }
  g_free (forest);
  g_free (host);
  return err;
}

/* Deletes the zone and its records, unless AD needs it. */
static GError *
zone_delete (LDAP *ld, const char *base, ZoneOp *op)
{
  char    *forest = NULL;
  char    *host   = NULL;
  read_root_dse (ld, base, &forest, &host);
  char    *name   = sbv_dn_rdn_value (op->zone_dn);
  gboolean ad     = name && is_ad_zone (name, base, forest);
  g_free (forest);
  g_free (host);

  GError *err = NULL;
  if (ad) {
    err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                       "%s holds the records AD needs, so Sambervise won't delete it.",
                       name);
  } else {
    int rc = tree_delete (ld, op->zone_dn);
    if (rc != LDAP_SUCCESS) err = ldap_error (ld, rc, "Couldn't delete the zone");
  }
  g_free (name);
  return err;
}

/* Worker: runs a zone create or delete. Runs on a GTask thread. */
static void
zone_op_thread (GTask *task, gpointer source, gpointer task_data,
                GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  ZoneOp        *op   = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }
  const char *base = sbv_connection_get_base_dn (conn);
  GError     *err  = op->zone_dn ? zone_delete (ld, base, op) : zone_create (ld, base, op);
  sbv_connection_release_ldap (conn);

  if (err) g_task_return_error (task, err);
  else     g_task_return_boolean (task, TRUE);
}

/* Starts a zone operation on a worker thread. Takes ownership of `op`. */
static void
start_zone_op (SbvConnection *conn, ZoneOp *op, GCancellable *cancellable,
               GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, op, (GDestroyNotify) zone_op_free);
  g_task_run_in_thread (task, zone_op_thread);
  g_object_unref (task);
}

void
sbv_dns_zone_create_async (SbvConnection *conn, const char *name,
                           const char *partition, GCancellable *cancellable,
                           GAsyncReadyCallback callback, gpointer user_data)
{
  ZoneOp *op    = g_new0 (ZoneOp, 1);
  op->name      = g_strdup (name);
  op->partition = g_strdup (partition);
  start_zone_op (conn, op, cancellable, callback, user_data);
}

void
sbv_dns_zone_delete_async (SbvConnection *conn, const char *zone_dn,
                           GCancellable *cancellable,
                           GAsyncReadyCallback callback, gpointer user_data)
{
  ZoneOp *op  = g_new0 (ZoneOp, 1);
  op->zone_dn = g_strdup (zone_dn);
  start_zone_op (conn, op, cancellable, callback, user_data);
}

gboolean
sbv_dns_zone_change_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ── Records ────────────────────────────────────────────────────────────── */

/* Sorts "@" first, then by name, then by type. */
static gint
entry_cmp (gconstpointer a, gconstpointer b)
{
  const SbvDnsEntry *ea = *(SbvDnsEntry * const *) a;
  const SbvDnsEntry *eb = *(SbvDnsEntry * const *) b;
  gboolean aa = strcmp (ea->name, "@") == 0;
  gboolean ab = strcmp (eb->name, "@") == 0;
  if (aa != ab) return aa ? -1 : 1;
  int c = g_ascii_strcasecmp (ea->name, eb->name);
  if (c) return c;
  return (int) ea->record->type - (int) eb->record->type;
}

/* Worker: lists the zone's dnsNode objects and decodes their records.
 * Runs on a GTask thread. */
static void
records_thread (GTask *task, gpointer source, gpointer task_data,
                GCancellable *cancellable)
{
  SbvConnection *conn    = SBV_CONNECTION (source);
  const char    *zone_dn = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  char          *attrs[] = { (char *) "dc", (char *) "dnsRecord",
                             (char *) "dNSTombstoned", NULL };
  struct timeval tv      = { 60, 0 };
  LDAPMessage   *res     = NULL;
  int rc = ldap_search_ext_s (ld, zone_dn, LDAP_SCOPE_ONELEVEL,
                              "(objectClass=dnsNode)", attrs, 0,
                              NULL, NULL, &tv, 0, &res);
  if (rc != LDAP_SUCCESS) {
    GError *err = ldap_error (ld, rc, "Couldn't list records");
    if (res) ldap_msgfree (res);
    sbv_connection_release_ldap (conn);
    g_task_return_error (task, err);
    return;
  }

  GPtrArray *out = g_ptr_array_new_with_free_func ((GDestroyNotify) sbv_dns_entry_free);
  for (LDAPMessage *e = ldap_first_entry (ld, res); e; e = ldap_next_entry (ld, e)) {
    if (is_tombstoned (ld, e)) continue;
    char *name = first_value (ld, e, "dc");
    char *dn   = ldap_get_dn (ld, e);
    struct berval **bv = ldap_get_values_len (ld, e, "dnsRecord");
    for (int i = 0; bv && bv[i]; i++) {
      SbvDnsRecord *r = sbv_dns_record_parse ((const guint8 *) bv[i]->bv_val,
                                              bv[i]->bv_len);
      if (!r || r->type == SBV_DNS_TYPE_TOMBSTONE) {
        sbv_dns_record_free (r);
        continue;
      }
      SbvDnsEntry *en = g_new0 (SbvDnsEntry, 1);
      en->name   = g_strdup (name ? name : "?");
      en->dn     = g_strdup (dn);
      en->record = r;
      g_ptr_array_add (out, en);
    }
    ldap_value_free_len (bv);
    ldap_memfree (dn);
    g_free (name);
  }
  ldap_msgfree (res);
  sbv_connection_release_ldap (conn);

  g_ptr_array_sort (out, entry_cmp);
  g_task_return_pointer (task, out, (GDestroyNotify) g_ptr_array_unref);
}

void
sbv_dns_records_list_async (SbvConnection *conn, const char *zone_dn,
                            GCancellable *cancellable,
                            GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, g_strdup (zone_dn), g_free);
  g_task_run_in_thread (task, records_thread);
  g_object_unref (task);
}

GPtrArray *
sbv_dns_records_list_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_pointer (G_TASK (result), error);
}

/* ── Changes ────────────────────────────────────────────────────────────── */

typedef enum { CHANGE_ADD, CHANGE_UPDATE, CHANGE_DELETE } ChangeKind;

typedef struct {
  ChangeKind  kind;
  char       *zone_dn;
  char       *name;      /* add only */
  char       *node_dn;   /* update and delete */
  guint16     type;
  char       *value;
  guint32     ttl;
  GBytes     *old_raw;   /* update and delete */
  gint        dynamic;   /* update only: -1 keep, 0 static, 1 dynamic */
} ChangeData;

/* Frees a change payload. */
static void
change_data_free (ChangeData *d)
{
  g_free (d->zone_dn);
  g_free (d->name);
  g_free (d->node_dn);
  g_free (d->value);
  if (d->old_raw) g_bytes_unref (d->old_raw);
  g_free (d);
}

/* Checks a new record against the name's live records: no exact
 * duplicate, and no CNAME next to anything else. Returns NULL when it
 * may be added. */
static GError *
check_conflicts (GPtrArray *existing, guint16 type, GBytes *candidate)
{
  gsize         clen = 0;
  const guint8 *cd   = g_bytes_get_data (candidate, &clen);
  SbvDnsRecord *cand = sbv_dns_record_parse (cd, clen);
  GError       *err  = NULL;

  for (guint i = 0; existing && i < existing->len && !err; i++) {
    GBytes       *b   = g_ptr_array_index (existing, i);
    gsize         len = 0;
    const guint8 *d   = g_bytes_get_data (b, &len);
    SbvDnsRecord *r   = sbv_dns_record_parse (d, len);
    if (!r || r->type == SBV_DNS_TYPE_TOMBSTONE) {
      sbv_dns_record_free (r);
      continue;
    }
    gboolean same = cand && r->type == type
                 && (type == SBV_DNS_TYPE_TXT ? strcmp (r->value, cand->value)
                                              : g_ascii_strcasecmp (r->value, cand->value)) == 0;
    if (same)
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP, "That record already exists.");
    else if (type == SBV_DNS_TYPE_CNAME)
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                         "A CNAME can't share a name with other records.");
    else if (r->type == SBV_DNS_TYPE_CNAME)
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                         "This name has a CNAME, so it can't have other records.");
    sbv_dns_record_free (r);
  }
  sbv_dns_record_free (cand);
  return err;
}

/* Counts the live records in `values`. */
static guint
live_count (GPtrArray *values)
{
  guint n = 0;
  for (guint i = 0; values && i < values->len; i++) {
    gsize         len = 0;
    const guint8 *d   = g_bytes_get_data (g_ptr_array_index (values, i), &len);
    if (len >= 4 && (d[2] | (d[3] << 8)) != SBV_DNS_TYPE_TOMBSTONE) n++;
  }
  return n;
}

/* Adds the record in `value` to `node_dn`, creating the node or
 * reviving a deleted one as needed. */
static GError *
do_add (LDAP *ld, ChangeData *d, const char *node_dn, GBytes *value)
{
  GPtrArray *existing = NULL;
  gboolean   tomb     = FALSE;
  int        rc       = read_node (ld, node_dn, &existing, &tomb);
  if (rc != LDAP_SUCCESS && rc != LDAP_NO_SUCH_OBJECT)
    return ldap_error (ld, rc, "Couldn't read the name");

  if (rc == LDAP_SUCCESS && !tomb) {
    GError *err = check_conflicts (existing, d->type, value);
    if (err) {
      g_ptr_array_unref (existing);
      return err;
    }
  }
  if (existing) g_ptr_array_unref (existing);

  gsize          len    = 0;
  const guint8  *vd     = g_bytes_get_data (value, &len);
  struct berval  bv     = { len, (char *) vd };
  struct berval *bvals[] = { &bv, NULL };

  if (rc == LDAP_NO_SUCH_OBJECT) {
    char   *oc[]   = { (char *) "top", (char *) "dnsNode", NULL };
    LDAPMod oc_mod = { LDAP_MOD_ADD, (char *) "objectClass", { .modv_strvals = oc } };
    LDAPMod rec    = { LDAP_MOD_ADD | LDAP_MOD_BVALUES, (char *) "dnsRecord",
                       { .modv_bvals = bvals } };
    LDAPMod *mods[] = { &oc_mod, &rec, NULL };
    rc = ldap_add_ext_s (ld, node_dn, mods, NULL, NULL);
  } else if (tomb) {
    char   *no[]    = { (char *) "FALSE", NULL };
    LDAPMod rec     = { LDAP_MOD_REPLACE | LDAP_MOD_BVALUES, (char *) "dnsRecord",
                        { .modv_bvals = bvals } };
    LDAPMod tmod    = { LDAP_MOD_REPLACE, (char *) "dNSTombstoned", { .modv_strvals = no } };
    LDAPMod *mods[] = { &rec, &tmod, NULL };
    rc = ldap_modify_ext_s (ld, node_dn, mods, NULL, NULL);
  } else {
    LDAPMod rec     = { LDAP_MOD_ADD | LDAP_MOD_BVALUES, (char *) "dnsRecord",
                        { .modv_bvals = bvals } };
    LDAPMod *mods[] = { &rec, NULL };
    rc = ldap_modify_ext_s (ld, node_dn, mods, NULL, NULL);
  }
  return rc == LDAP_SUCCESS ? NULL : ldap_error (ld, rc, "Couldn't add the record");
}

/* Swaps the old value for the new one in a single modify, so it fails
 * cleanly if the old value has gone. */
static GError *
do_update (LDAP *ld, ChangeData *d, GBytes *value)
{
  gsize          olen = 0, nlen = 0;
  const guint8  *od   = g_bytes_get_data (d->old_raw, &olen);
  const guint8  *nd   = g_bytes_get_data (value, &nlen);
  struct berval  obv  = { olen, (char *) od };
  struct berval  nbv  = { nlen, (char *) nd };
  struct berval *ov[] = { &obv, NULL };
  struct berval *nv[] = { &nbv, NULL };
  LDAPMod del = { LDAP_MOD_DELETE | LDAP_MOD_BVALUES, (char *) "dnsRecord", { .modv_bvals = ov } };
  LDAPMod add = { LDAP_MOD_ADD    | LDAP_MOD_BVALUES, (char *) "dnsRecord", { .modv_bvals = nv } };
  LDAPMod *mods[] = { &del, &add, NULL };

  int rc = ldap_modify_ext_s (ld, d->node_dn, mods, NULL, NULL);
  return rc == LDAP_SUCCESS ? NULL : ldap_error (ld, rc, "Couldn't change the record");
}

/* Removes the old value, or the whole name when nothing else is left on
 * it and it isn't the zone itself. */
static GError *
do_delete (LDAP *ld, ChangeData *d)
{
  GPtrArray *existing = NULL;
  gboolean   tomb     = FALSE;
  int        rc       = read_node (ld, d->node_dn, &existing, &tomb);
  if (rc != LDAP_SUCCESS)
    return ldap_error (ld, rc, "Couldn't delete the record");

  char    *name    = sbv_dn_rdn_value (d->node_dn);
  gboolean is_apex = g_strcmp0 (name, "@") == 0;
  g_free (name);
  guint    live    = live_count (existing);
  guint    ns      = 0;
  for (guint i = 0; i < existing->len; i++) {
    gsize         len = 0;
    const guint8 *v   = g_bytes_get_data (g_ptr_array_index (existing, i), &len);
    if (len >= 4 && (v[2] | (v[3] << 8)) == SBV_DNS_TYPE_NS) ns++;
  }
  g_ptr_array_unref (existing);

  if (is_apex && d->type == SBV_DNS_TYPE_NS && ns <= 1)
    return g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                        "This is the zone's only NS record. Add another NS "
                        "record before deleting this one.");

  if (live <= 1 && !is_apex) {
    rc = ldap_delete_ext_s (ld, d->node_dn, NULL, NULL);
  } else {
    gsize          olen = 0;
    const guint8  *od   = g_bytes_get_data (d->old_raw, &olen);
    struct berval  obv  = { olen, (char *) od };
    struct berval *ov[] = { &obv, NULL };
    LDAPMod del = { LDAP_MOD_DELETE | LDAP_MOD_BVALUES, (char *) "dnsRecord",
                    { .modv_bvals = ov } };
    LDAPMod *mods[] = { &del, NULL };
    rc = ldap_modify_ext_s (ld, d->node_dn, mods, NULL, NULL);
  }
  return rc == LDAP_SUCCESS ? NULL : ldap_error (ld, rc, "Couldn't delete the record");
}

/* Worker: applies one change, then raises the zone's SOA serial. The
 * new record carries the new serial. Runs on a GTask thread. */
static void
change_thread (GTask *task, gpointer source, gpointer task_data,
               GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  ChangeData    *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  GBytes *soa    = read_soa (ld, d->zone_dn);
  guint32 serial = 0;
  if (soa) sbv_dns_soa_serial (soa, &serial);
  guint32 next   = serial + 1 ? serial + 1 : 1;

  GError *err   = NULL;
  GBytes *value = NULL;
  if (d->kind != CHANGE_DELETE)
    value = sbv_dns_record_build (d->type, d->value, d->ttl, next, &err);
  if (value && d->kind == CHANGE_UPDATE) {
    /* Keep the old timestamp unless asked to change between dynamic and
     * static. A newly dynamic record is stamped with the current time. */
    gsize         olen  = 0;
    const guint8 *od    = g_bytes_get_data (d->old_raw, &olen);
    SbvDnsRecord *old   = sbv_dns_record_parse (od, olen);
    guint32       was   = old ? old->timestamp : 0;
    guint32       stamp = d->dynamic < 0 ? was
                        : d->dynamic == 0 ? 0
                        : was ? was : sbv_dns_timestamp_now ();
    if (stamp) {
      GBytes *stamped = sbv_dns_record_with_stamp (value, next, stamp);
      g_bytes_unref (value);
      value = stamped;
    }
    sbv_dns_record_free (old);
  }

  if (!err) {
    switch (d->kind) {
      case CHANGE_ADD: {
        char *node_dn = sbv_dn_build ("DC", d->name, d->zone_dn);
        err = do_add (ld, d, node_dn, value);
        g_free (node_dn);
        break;
      }
      case CHANGE_UPDATE:
        err = do_update (ld, d, value);
        break;
      case CHANGE_DELETE:
        err = do_delete (ld, d);
        break;
    }
  }
  if (!err && soa) write_soa (ld, d->zone_dn, soa, next);
  sbv_connection_release_ldap (conn);

  if (soa)   g_bytes_unref (soa);
  if (value) g_bytes_unref (value);
  if (err) g_task_return_error (task, err);
  else     g_task_return_boolean (task, TRUE);
}

/* Starts a change on a worker thread. Takes ownership of `d`. */
static void
start_change (SbvConnection *conn, ChangeData *d, GCancellable *cancellable,
              GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) change_data_free);
  g_task_run_in_thread (task, change_thread);
  g_object_unref (task);
}

void
sbv_dns_record_add_async (SbvConnection *conn, const char *zone_dn,
                          const char *name, guint16 type, const char *value,
                          guint32 ttl, GCancellable *cancellable,
                          GAsyncReadyCallback callback, gpointer user_data)
{
  ChangeData *d = g_new0 (ChangeData, 1);
  d->kind    = CHANGE_ADD;
  d->zone_dn = g_strdup (zone_dn);
  d->name    = g_strdup (name);
  d->type    = type;
  d->value   = g_strdup (value);
  d->ttl     = ttl;
  start_change (conn, d, cancellable, callback, user_data);
}

void
sbv_dns_record_update_async (SbvConnection *conn, const char *zone_dn,
                             const char *node_dn, SbvDnsRecord *old,
                             const char *value, guint32 ttl, gint dynamic,
                             GCancellable *cancellable,
                             GAsyncReadyCallback callback, gpointer user_data)
{
  ChangeData *d = g_new0 (ChangeData, 1);
  d->kind    = CHANGE_UPDATE;
  d->zone_dn = g_strdup (zone_dn);
  d->node_dn = g_strdup (node_dn);
  d->type    = old->type;
  d->value   = g_strdup (value);
  d->ttl     = ttl;
  d->old_raw = g_bytes_ref (old->raw);
  d->dynamic = dynamic;
  start_change (conn, d, cancellable, callback, user_data);
}

void
sbv_dns_record_delete_async (SbvConnection *conn, const char *zone_dn,
                             const char *node_dn, SbvDnsRecord *old,
                             GCancellable *cancellable,
                             GAsyncReadyCallback callback, gpointer user_data)
{
  ChangeData *d = g_new0 (ChangeData, 1);
  d->kind    = CHANGE_DELETE;
  d->zone_dn = g_strdup (zone_dn);
  d->node_dn = g_strdup (node_dn);
  d->type    = old->type;
  d->old_raw = g_bytes_ref (old->raw);
  start_change (conn, d, cancellable, callback, user_data);
}

/* Aging settings for the worker. */
typedef struct {
  char    *zone_dn;
  guint32  values[3];   /* aging, no-refresh, refresh */
} AgingData;

/* Frees an AgingData. */
static void
aging_data_free (AgingData *d)
{
  g_free (d->zone_dn);
  g_free (d);
}

/* Worker: swaps the zone's three aging properties for new ones in one
 * modify. Runs on a GTask thread. */
static void
aging_thread (GTask *task, gpointer source, gpointer task_data,
              GCancellable *cancellable)
{
  static const guint32 ids[3] = { SBV_DNS_PROP_AGING, SBV_DNS_PROP_NOREFRESH,
                                  SBV_DNS_PROP_REFRESH };
  SbvConnection *conn = SBV_CONNECTION (source);
  AgingData     *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  char          *attrs[] = { (char *) "dNSProperty", NULL };
  struct timeval tv      = { 30, 0 };
  LDAPMessage   *res     = NULL;
  GError        *err     = NULL;
  int rc = ldap_search_ext_s (ld, d->zone_dn, LDAP_SCOPE_BASE, "(objectClass=dnsZone)",
                              attrs, 0, NULL, NULL, &tv, 0, &res);
  LDAPMessage *e = rc == LDAP_SUCCESS ? ldap_first_entry (ld, res) : NULL;
  if (!e) {
    err = ldap_error (ld, rc == LDAP_SUCCESS ? LDAP_NO_SUCH_OBJECT : rc,
                      "Couldn't read the zone");
  } else {
    struct berval **pv = ldap_get_values_len (ld, e, "dNSProperty");
    GPtrArray *old = g_ptr_array_new ();
    for (int i = 0; pv && pv[i]; i++) {
      guint32 id, v;
      if (sbv_dns_prop_dword ((const guint8 *) pv[i]->bv_val, pv[i]->bv_len, &id, &v) &&
          (id == ids[0] || id == ids[1] || id == ids[2]))
        g_ptr_array_add (old, pv[i]);
    }
    g_ptr_array_add (old, NULL);

    GBytes        *nb[3];
    struct berval  nbv[3];
    struct berval *nv[4];
    for (int i = 0; i < 3; i++) {
      nb[i] = sbv_dns_prop_build_dword (ids[i], d->values[i]);
      gsize n = 0;
      nbv[i].bv_val = (char *) g_bytes_get_data (nb[i], &n);
      nbv[i].bv_len = n;
      nv[i] = &nbv[i];
    }
    nv[3] = NULL;

    LDAPMod del = { LDAP_MOD_DELETE | LDAP_MOD_BVALUES, (char *) "dNSProperty",
                    { .modv_bvals = (struct berval **) old->pdata } };
    LDAPMod add = { LDAP_MOD_ADD    | LDAP_MOD_BVALUES, (char *) "dNSProperty",
                    { .modv_bvals = nv } };
    LDAPMod *mods[] = { old->len > 1 ? &del : &add, old->len > 1 ? &add : NULL, NULL };
    rc = ldap_modify_ext_s (ld, d->zone_dn, mods, NULL, NULL);
    if (rc != LDAP_SUCCESS) err = ldap_error (ld, rc, "Couldn't save the aging settings");

    for (int i = 0; i < 3; i++) g_bytes_unref (nb[i]);
    g_ptr_array_free (old, TRUE);
    ldap_value_free_len (pv);
  }
  if (res) ldap_msgfree (res);
  sbv_connection_release_ldap (conn);
  if (err) g_task_return_error (task, err);
  else     g_task_return_boolean (task, TRUE);
}

void
sbv_dns_zone_aging_async (SbvConnection *conn, const char *zone_dn,
                          gboolean aging, guint32 norefresh_hours,
                          guint32 refresh_hours, GCancellable *cancellable,
                          GAsyncReadyCallback callback, gpointer user_data)
{
  AgingData *d = g_new0 (AgingData, 1);
  d->zone_dn   = g_strdup (zone_dn);
  d->values[0] = aging ? 1 : 0;
  d->values[1] = norefresh_hours;
  d->values[2] = refresh_hours;
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) aging_data_free);
  g_task_run_in_thread (task, aging_thread);
  g_object_unref (task);
}

/* Owned copy of an SOA edit for the worker. */
typedef struct {
  char      *zone_dn;
  SbvDnsSoa  soa;
} SoaData;

/* Frees an SoaData. */
static void
soa_data_free (SoaData *d)
{
  g_free (d->zone_dn);
  sbv_dns_soa_clear (&d->soa);
  g_free (d);
}

/* Worker: swaps the SOA for the edited one with the next serial. The old
 * value is deleted by exact match, so a change made meanwhile by another
 * tool makes this fail rather than be lost. Runs on a GTask thread. */
static void
soa_update_thread (GTask *task, gpointer source, gpointer task_data,
                   GCancellable *cancellable)
{
  SbvConnection *conn = SBV_CONNECTION (source);
  SoaData       *d    = task_data;
  (void) cancellable;

  LDAP *ld = sbv_connection_acquire_ldap (conn);
  if (!ld) {
    sbv_connection_release_ldap (conn);
    g_task_return_new_error (task, SBV_ERROR, SBV_ERROR_CONNECTION, "Not connected");
    return;
  }

  GError *err = NULL;
  GBytes *old = read_soa (ld, d->zone_dn);
  guint32 serial = 0;
  if (!old || !sbv_dns_soa_serial (old, &serial)) {
    err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP, "The zone has no SOA record to edit.");
  } else {
    d->soa.serial = serial + 1 ? serial + 1 : 1;
    GBytes *new_soa = sbv_dns_soa_replace (old, &d->soa);
    if (!new_soa) {
      err = g_error_new (SBV_ERROR, SBV_ERROR_LDAP,
                         "Enter the name server and contact as host names, "
                         "such as dc1.example.com and hostmaster.example.com.");
    } else {
      gsize          ol = 0, nl = 0;
      const guint8  *od = g_bytes_get_data (old, &ol);
      const guint8  *nd = g_bytes_get_data (new_soa, &nl);
      struct berval  obv = { ol, (char *) od }, nbv = { nl, (char *) nd };
      struct berval *ov[] = { &obv, NULL }, *nv[] = { &nbv, NULL };
      LDAPMod del = { LDAP_MOD_DELETE | LDAP_MOD_BVALUES, (char *) "dnsRecord", { .modv_bvals = ov } };
      LDAPMod add = { LDAP_MOD_ADD    | LDAP_MOD_BVALUES, (char *) "dnsRecord", { .modv_bvals = nv } };
      LDAPMod *mods[] = { &del, &add, NULL };
      char *apex = sbv_dn_build ("DC", "@", d->zone_dn);
      int   rc   = ldap_modify_ext_s (ld, apex, mods, NULL, NULL);
      if (rc != LDAP_SUCCESS) err = ldap_error (ld, rc, "Couldn't save the SOA record");
      g_free (apex);
      g_bytes_unref (new_soa);
    }
  }
  sbv_connection_release_ldap (conn);
  if (old) g_bytes_unref (old);
  if (err) g_task_return_error (task, err);
  else     g_task_return_boolean (task, TRUE);
}

void
sbv_dns_soa_update_async (SbvConnection *conn, const char *zone_dn,
                          const SbvDnsSoa *soa, GCancellable *cancellable,
                          GAsyncReadyCallback callback, gpointer user_data)
{
  SoaData *d = g_new0 (SoaData, 1);
  d->zone_dn = g_strdup (zone_dn);
  d->soa     = *soa;
  d->soa.mname = g_strdup (soa->mname);
  d->soa.rname = g_strdup (soa->rname);
  GTask *task = g_task_new (conn, cancellable, callback, user_data);
  g_task_set_task_data (task, d, (GDestroyNotify) soa_data_free);
  g_task_run_in_thread (task, soa_update_thread);
  g_object_unref (task);
}

gboolean
sbv_dns_record_change_finish (SbvConnection *conn, GAsyncResult *result, GError **error)
{
  (void) conn;
  return g_task_propagate_boolean (G_TASK (result), error);
}
