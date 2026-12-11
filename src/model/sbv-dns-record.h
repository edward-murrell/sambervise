#pragma once

#include <glib.h>

G_BEGIN_DECLS

/* AD-integrated DNS data. Zones are dnsZone objects and names are
 * dnsNode objects in LDAP. Each node's dnsRecord values hold one record
 * each in the binary layout from MS-DNSP 2.3.2.2. These helpers decode
 * and build those values. Pure functions, no I/O. */

enum {
  SBV_DNS_TYPE_TOMBSTONE = 0,
  SBV_DNS_TYPE_A         = 1,
  SBV_DNS_TYPE_NS        = 2,
  SBV_DNS_TYPE_CNAME     = 5,
  SBV_DNS_TYPE_SOA       = 6,
  SBV_DNS_TYPE_PTR       = 12,
  SBV_DNS_TYPE_MX        = 15,
  SBV_DNS_TYPE_TXT       = 16,
  SBV_DNS_TYPE_AAAA      = 28,
  SBV_DNS_TYPE_SRV       = 33,
};

/* Rank of records the zone itself owns. Sambervise writes this. */
#define SBV_DNS_RANK_ZONE 0xF0

/* TTL samba-tool uses for new records. */
#define SBV_DNS_DEFAULT_TTL 900

/* One decoded dnsRecord value. */
typedef struct {
  guint16  type;
  guint8   rank;
  guint32  serial;
  guint32  ttl;
  guint32  timestamp;   /* hours since 1601; 0 for a static record */
  char    *value;       /* data as text, e.g. "192.168.1.5" or "host.example.com" */
  GBytes  *raw;         /* the whole value as stored, for exact deletes */
} SbvDnsRecord;

void          sbv_dns_record_free  (SbvDnsRecord *record);

/* Decodes one dnsRecord value. Unknown types keep their data as hex.
 * Returns NULL when the value is too short or malformed. */
SbvDnsRecord *sbv_dns_record_parse (const guint8 *data, gsize len);

/* Returns the type's name, e.g. "AAAA", or "TYPE<n>" for others.
 * Caller frees. */
char         *sbv_dns_type_name    (guint16 type);

/* TRUE for the types Sambervise can add and edit: A, AAAA, CNAME, PTR,
 * NS, MX, SRV and TXT. SOA is read-only. */
gboolean      sbv_dns_type_editable (guint16 type);

/* Builds a dnsRecord value for an editable type. `value` takes the same
 * form the record shows in the list: an address for A and AAAA, a host
 * name for CNAME, PTR and NS, "<preference> <host>" for MX,
 * "<priority> <weight> <port> <host>" for SRV, and for TXT either plain
 * text or "quoted" "strings". Returns NULL and sets `error` when the
 * value isn't valid for the type. */
GBytes       *sbv_dns_record_build (guint16      type,
                                    const char  *value,
                                    guint32      ttl,
                                    guint32      serial,
                                    GError     **error);

/* Returns a placeholder for the value of a new A or AAAA record. With a
 * `sample` address from the zone, it keeps that network: "192.168.1.5"
 * gives "192.168.1.x", and "fd12:3456:789a:1::5" gives
 * "fd12:3456:789a:1::x". Without one it gives "192.168.1.10" or
 * "fd00::10". Other types give an example value. Caller frees. */
char         *sbv_dns_value_hint   (guint16 type, const char *sample);

/* Returns one line saying what the value of `type` holds, for the
 * dialog. Static string. */
const char   *sbv_dns_value_format (guint16 type);

/* Returns a copy of a dnsRecord value with the header's serial and
 * timestamp replaced. A timestamp of 0 makes the record static. Others
 * are hours since 1601 and make it dynamic. NULL when `raw` is too short
 * to be a record. */
GBytes       *sbv_dns_record_with_stamp (GBytes *raw, guint32 serial, guint32 timestamp);

/* The current time as a dnsRecord timestamp: hours since 1601. */
guint32       sbv_dns_timestamp_now (void);

/* Reads the serial from an SOA dnsRecord value. Returns FALSE when it
 * isn't a well-formed SOA record. */
gboolean      sbv_dns_soa_serial   (GBytes *raw, guint32 *serial);

/* Returns a copy of an SOA dnsRecord value with its serial, in both the
 * header and the SOA data, set to `serial`. NULL when `raw` isn't SOA. */
GBytes       *sbv_dns_soa_with_serial (GBytes *raw, guint32 serial);

/* The editable parts of a zone's SOA record. */
typedef struct {
  char    *mname;     /* primary name server */
  char    *rname;     /* contact mailbox in DNS form */
  guint32  serial;
  guint32  refresh;
  guint32  retry;
  guint32  expire;
  guint32  minimum;   /* negative caching TTL */
  guint32  ttl;       /* the SOA record's own TTL */
} SbvDnsSoa;

/* Decodes an SOA dnsRecord value into `out`. Returns FALSE when it isn't
 * a well-formed SOA. Free the strings with sbv_dns_soa_clear. */
gboolean      sbv_dns_soa_parse    (GBytes *raw, SbvDnsSoa *out);

/* Frees the strings in `soa` and zeroes it. */
void          sbv_dns_soa_clear    (SbvDnsSoa *soa);

/* Returns `old` with its SOA data and TTL replaced from `soa`. Keeps the
 * header's rank, flags and timestamp. NULL when `old` isn't SOA or a
 * name in `soa` isn't valid. */
GBytes       *sbv_dns_soa_replace  (GBytes *old, const SbvDnsSoa *soa);

/* dNSProperty ids for zone aging (MS-DNSP 2.3.2.1.1). */
enum {
  SBV_DNS_PROP_NOREFRESH = 0x10,   /* hours */
  SBV_DNS_PROP_REFRESH   = 0x20,   /* hours */
  SBV_DNS_PROP_AGING     = 0x40,   /* 0 or 1 */
};

/* Reads the id of a dNSProperty value, and its data as a 32-bit number
 * when it holds at least four bytes (otherwise `*value` is 0). Returns
 * FALSE when the value is too short to be a property. */
gboolean      sbv_dns_prop_dword   (const guint8 *data, gsize len,
                                    guint32 *id, guint32 *value);

/* Builds a dNSProperty value holding one 32-bit number. */
GBytes       *sbv_dns_prop_build_dword (guint32 id, guint32 value);

/* Checks a host name for a CNAME or PTR target or a record name: dot
 * separated labels of 1 to 63 bytes, 255 bytes in all. A trailing dot is
 * allowed. "@" is allowed only when `allow_at` is TRUE. */
gboolean      sbv_dns_name_valid   (const char *name, gboolean allow_at);

/* Builds an SOA dnsRecord value for a new zone. `mname` is the primary
 * name server and `rname` the contact mailbox in DNS form, such as
 * hostmaster.example.com. */
GBytes       *sbv_dns_soa_build    (const char *mname,
                                    const char *rname,
                                    guint32     serial,
                                    guint32     refresh,
                                    guint32     retry,
                                    guint32     expire,
                                    guint32     minimum,
                                    guint32     ttl);

/* Turns what the user typed for a new zone into its name, in lower case
 * with no trailing dot. A network such as 192.168.9.0/24 or
 * 2001:db8::/48 becomes its reverse zone, 9.168.192.in-addr.arpa or
 * 8.b.d.0.1.0.0.2.ip6.arpa. Returns NULL with `*error` set to a message
 * for the user when it isn't valid. Caller frees. */
char         *sbv_dns_zone_name_normalise (const char  *text,
                                           char       **error);

/* Finds where the PTR record for `address` (IPv4 or IPv6) goes: the
 * longest of `zones` that its reverse name ends in, and the name relative
 * to that zone. For 192.168.9.10 and the zone 9.168.192.in-addr.arpa the
 * name is "10". Returns FALSE when `address` isn't an address or no zone
 * covers it. Caller frees both outputs. */
gboolean      sbv_dns_reverse_target (const char          *address,
                                      const char * const  *zones,
                                      char               **zone_out,
                                      char               **name_out);

G_END_DECLS
