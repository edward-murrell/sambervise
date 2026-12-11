#pragma once

#include <gio/gio.h>
#include "sbv-connection.h"
#include "../model/sbv-dns-record.h"

G_BEGIN_DECLS

/* AD-integrated DNS over LDAP (R10). Zones live under CN=MicrosoftDNS in
 * the DomainDnsZones and ForestDnsZones partitions, or under CN=System
 * for older zones. No DNS RPC is used. Every change also raises the
 * zone's SOA serial by one, so secondary servers see it. */

/* One zone. */
typedef struct {
  char *name;        /* e.g. "example.com" */
  char *dn;
  char *partition;   /* "Domain", "Forest" or "Legacy" */
  gboolean ad_zone;  /* the AD domain's zone or _msdcs.<forest>; never deleted */
  gboolean aging;             /* stale dynamic records may be scavenged */
  guint32  norefresh_hours;   /* 0 when the zone doesn't say */
  guint32  refresh_hours;
} SbvDnsZone;

void sbv_dns_zone_free (SbvDnsZone *zone);

/* One record and the name it sits on. */
typedef struct {
  char         *name;   /* node name, "@" for the zone itself */
  char         *dn;     /* the dnsNode DN */
  SbvDnsRecord *record;
} SbvDnsEntry;

void sbv_dns_entry_free (SbvDnsEntry *entry);

/* Lists every zone, forward zones first. The finish call returns a
 * GPtrArray of SbvDnsZone that frees its items. */
void       sbv_dns_zones_list_async   (SbvConnection       *conn,
                                       GCancellable        *cancellable,
                                       GAsyncReadyCallback  callback,
                                       gpointer             user_data);
GPtrArray *sbv_dns_zones_list_finish  (SbvConnection  *conn,
                                       GAsyncResult   *result,
                                       GError        **error);

/* Creates a primary zone called `name` in the "Domain" or "Forest"
 * partition, readable by every DC in it. `name` must have passed
 * sbv_dns_zone_name_normalise. The zone gets an SOA and an NS record
 * naming the DC Sambervise is connected to, as samba-tool's zonecreate
 * does. Refuses a name that is already a zone. */
void       sbv_dns_zone_create_async  (SbvConnection       *conn,
                                       const char          *name,
                                       const char          *partition,
                                       GCancellable        *cancellable,
                                       GAsyncReadyCallback  callback,
                                       gpointer             user_data);

/* Deletes the zone at `zone_dn` and every record in it. Refuses the AD
 * domain's own zones. */
void       sbv_dns_zone_delete_async  (SbvConnection       *conn,
                                       const char          *zone_dn,
                                       GCancellable        *cancellable,
                                       GAsyncReadyCallback  callback,
                                       gpointer             user_data);

/* Finish call for zone create and delete. */
gboolean   sbv_dns_zone_change_finish (SbvConnection  *conn,
                                       GAsyncResult   *result,
                                       GError        **error);

/* Sets the zone's aging switch and its no-refresh and refresh intervals
 * in hours. Finish with sbv_dns_zone_change_finish. */
void       sbv_dns_zone_aging_async   (SbvConnection       *conn,
                                       const char          *zone_dn,
                                       gboolean             aging,
                                       guint32              norefresh_hours,
                                       guint32              refresh_hours,
                                       GCancellable        *cancellable,
                                       GAsyncReadyCallback  callback,
                                       gpointer             user_data);

/* Replaces the zone's SOA with the names and timers in `soa`. The
 * serial in `soa` is ignored: the DC's current serial goes up by one.
 * Finish with sbv_dns_record_change_finish. */
void       sbv_dns_soa_update_async   (SbvConnection       *conn,
                                       const char          *zone_dn,
                                       const SbvDnsSoa     *soa,
                                       GCancellable        *cancellable,
                                       GAsyncReadyCallback  callback,
                                       gpointer             user_data);

/* Lists the live records in the zone at `zone_dn`, sorted by name and
 * type. Deleted names are left out. The finish call returns a GPtrArray
 * of SbvDnsEntry that frees its items. */
void       sbv_dns_records_list_async  (SbvConnection       *conn,
                                        const char          *zone_dn,
                                        GCancellable        *cancellable,
                                        GAsyncReadyCallback  callback,
                                        gpointer             user_data);
GPtrArray *sbv_dns_records_list_finish (SbvConnection  *conn,
                                        GAsyncResult   *result,
                                        GError        **error);

/* Adds a record of an editable type to `name` in the zone, creating the
 * name if needed. Refuses a duplicate, and a CNAME next to other
 * records. */
void       sbv_dns_record_add_async    (SbvConnection       *conn,
                                        const char          *zone_dn,
                                        const char          *name,
                                        guint16              type,
                                        const char          *value,
                                        guint32              ttl,
                                        GCancellable        *cancellable,
                                        GAsyncReadyCallback  callback,
                                        gpointer             user_data);

/* Replaces `old` on the name at `node_dn` with a new value and TTL of
 * the same type. `dynamic` is -1 to keep the record dynamic or static as
 * it was, 0 to make it static, or 1 to make it dynamic. A dynamic record
 * can be scavenged when the zone ages records. Fails if `old` has
 * changed on the DC since it was read. */
void       sbv_dns_record_update_async (SbvConnection       *conn,
                                        const char          *zone_dn,
                                        const char          *node_dn,
                                        SbvDnsRecord        *old,
                                        const char          *value,
                                        guint32              ttl,
                                        gint                 dynamic,
                                        GCancellable        *cancellable,
                                        GAsyncReadyCallback  callback,
                                        gpointer             user_data);

/* Deletes `old` from the name at `node_dn`. The name goes too when it
 * has no records left, unless it is the zone itself. Refuses to delete
 * the zone's last NS record. */
void       sbv_dns_record_delete_async (SbvConnection       *conn,
                                        const char          *zone_dn,
                                        const char          *node_dn,
                                        SbvDnsRecord        *old,
                                        GCancellable        *cancellable,
                                        GAsyncReadyCallback  callback,
                                        gpointer             user_data);

/* Finish call for add, update and delete. */
gboolean   sbv_dns_record_change_finish (SbvConnection  *conn,
                                         GAsyncResult   *result,
                                         GError        **error);

struct ldap;

/* Checks which of `hosts` (fully qualified names) have an A or AAAA record
 * in an AD-integrated zone. Each name goes to the zone that is its
 * longest suffix. Returns a set of the names that do, lower case.
 * Synchronous: the caller holds the LDAP lock. */
GHashTable *sbv_dns_hosts_with_address_locked (struct ldap        *ld,
                                               const char         *base,
                                               const char * const *hosts);

G_END_DECLS
