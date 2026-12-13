# Changelog

All notable changes to Sambervise are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.18.0] - 2026-12-13

### Added
- A Permissions… button on users, groups, computers, contacts, OUs and
  Raw LDAP entries shows who can read and change the object. It lists
  the owner, whether the object takes permissions from its parent, and
  each allow and deny entry with the account, the rights and the
  objects it applies to. Entries set on the object and inherited
  entries are listed apart, and a search box filters them. Accounts,
  attributes, object classes and extended rights such as Reset Password
  show by name. The view is read-only.

## [0.17.0] - 2026-12-11

### Added
- A Deleted Objects page lists the domain's deleted users, computers,
  groups, contacts and OUs, newest first. Restore puts one back in its
  old container, and Restore Elsewhere picks another. The page says
  whether the Recycle Bin is on. With it off, Samba keeps only an
  object's name, SID and account flags, so a restored user or computer
  comes back disabled and needs a password and its groups again.
- Saving a user's UID or a group's GID raises the domain's ADUC next-UID
  or next-GID value past it, as ADUC's UNIX Attributes tab does. The
  value only goes up, and only where the domain already has one.
- DNS Edit Record has a Dynamic box. Untick it to keep a record for
  good. Tick it to let the zone's aging scavenge it.

### Fixed
- Editing a dynamic DNS record made it static. It now stays dynamic.
- The container picker freed its caller's data before handing back the
  chosen container. Only the new Restore Elsewhere hit this.

## [0.16.0] - 2026-12-11

### Added
- Change the primary group of a user or computer with the star button
  beside a group in Member Of. Only global and universal security
  groups qualify, as on Windows. Samba moves the old primary group into
  the explicit memberships.
- Primary groups outside the well-known ones now show their name. Before,
  they showed as "RID 1128" and similar.
- Users list filters: Inactive shows accounts with no logon in a number
  of days, and Old password shows passwords older than it. The days
  default to 90. Accounts that never logged on count once they are that
  old, so new accounts don't show.
- Computers list filters: Inactive works the same way. No DNS shows
  computers whose DNS host name has no A or AAAA record in the DC's DNS
  zones, or that have no DNS host name.
- User details show the last logon and when the password was set.
  Computer details show the last logon and whether the DNS host name has
  an address record.
- DNS Add Record can also add the PTR record for a new A or AAAA record.
  The box names the reverse zone it will use, or says that no reverse
  zone covers the address.
- DNS: edit a zone's SOA record with the pencil on its row. The name
  server, contact, timers and TTL can change. The serial goes up by one.
- DNS: the Aging… button sets whether a zone scavenges stale records,
  with its no-refresh and refresh intervals in hours.
- DNS: dynamic records show a refresh icon. Its tooltip gives when the
  record was last refreshed.
- Raw LDAP saved filters: the bookmark button beside the filter box saves
  the current filter under a name, runs a saved one, or removes it. They
  are kept in `~/.config/sambervise/queries.ini` for every connection.
- The KRB tag on a Kerberos connection turns orange when there is no
  valid ticket for that domain's realm. Its tooltip names the ticket's
  account and expiry time, or says to run kinit. It updates when the
  window regains focus.
- Copy User also copies the template's primary group when it isn't
  Domain Users. The copy leaves Domain Users when the template isn't an
  explicit member of it, so both accounts end up in the same groups.

### Changed
- The Raw LDAP browser edits each value of an attribute in its own box,
  with + to add a value and − to remove one. Values may now contain
  semicolons. Before, every value was typed into one box split on "; ".
- Attributes that hold whole numbers, such as `uidNumber`, show an error
  and block saving until the value is a number again.
- `objectSid` and `objectGUID` show as `S-1-5-21-…` and dashed GUIDs on
  every page's attribute list and in the Raw LDAP browser. The browser
  shows them read-only.
- Dates and durations get a readable note: `pwdLastSet`, `lastLogon`,
  `lockoutTime` and other timestamps show the local date and time.
  `maxPwdAge`, `lockoutDuration` and other intervals show "42 days" or
  "30 minutes". `whenCreated` and `whenChanged` show local time.

### Fixed
- Removing a newly added, unsaved attribute row in the Raw LDAP browser
  could crash the app.
- The Users page now shows when a lockout ends using the user's
  fine-grained password policy, when one applies. It used the domain's
  lockout duration for everyone.
- The app no longer logs GTK label size warnings when the DNS record
  and zone dialogs open, or when any confirmation dialog opens.

## [0.15.0] - 2026-12-10

### Added
- Add, edit and delete MX, SRV, TXT and NS records on the DNS page. The
  value takes the same form the list shows, such as
  `10 mail.example.com` for MX, and the dialog says what each type
  needs. TXT takes plain text or several `"quoted" "strings"`.
- Create DNS zones with the + button beside Zones. Type a name such as
  `example.org`, or a network such as `192.168.9.0/24` to get its
  reverse zone. Choose whether the zone goes to all DCs in the domain
  or in the forest. New zones start with an SOA and an NS record for
  the DC you are connected to, as `samba-tool dns zonecreate` does.
- Delete a zone and all its records, after typing its name to confirm.
  The domain's own zone and `_msdcs` can't be deleted.
- A Mail section on groups, for distribution lists and mail-enabled
  security groups. Set the email address, the display name for address
  books, and other addresses such as aliases. A plain address in the
  list gets `smtp:` added. `SMTP:` in capitals marks the primary
  address, which has to match the email address.
- Saving a group's mail settings checks that no other user, contact or
  group already has one of its addresses.
- The Add Member dialog on groups lists contacts and other groups as
  well as users, with a column saying which each is. Members already in
  the group are left out.
- A Replication page in the sidebar. It shows the replication partners
  of the DC you are connected to, for each partition: when each link
  last worked, and the error and count of failures in a row when it
  doesn't. A summary at the top says whether every link is working.
  This covers what `samba-tool drs showrepl` shows. Forcing replication
  still needs `samba-tool drs replicate`.

### Changed
- Sambervise won't delete a zone's last NS record.

### Fixed
- Closing a group's Add Member dialog before its list had loaded could
  crash Sambervise.

## [0.14.0] - 2026-11-27

### Added
- Sambervise reads hostadmin's ID mapping record, which says how the
  domain's Linux hosts turn users and groups into Unix IDs. Its range
  becomes the UID and GID range when the connection sets none, so
  Suggest picks numbers the hosts accept.
- The status bar tooltip and Probe results show the record, or say why
  an invalid record is ignored.
- In a domain whose record says `rid`, the Users and Groups pages warn
  that hosts ignore the UID and GID fields, and show the IDs hosts
  really use.

### Changed
- The Users, Groups, Computers and Contacts lists are sorted by name,
  ignoring case. So is the user list in a group's Add Member dialog.
  They used to follow whatever order the DC returned.

### Fixed
- The next free UID and GID that ADUC's UNIX Attributes tab stores on
  the DC are now found. Sambervise looked one level too high, so the
  status bar and Probe never showed them.
- Probe now says why it skipped the UID and GID ranges, such as when
  the password field is empty, instead of leaving them out silently.

## [0.13.0] - 2026-11-22

### Added
- A Sites page lists each site with its DCs, and each subnet with the
  site it maps to. Subnets with no site get a warning.
- Create, rename and delete sites, and edit their descriptions. A site
  can't be deleted while a DC still belongs to it.
- Create and delete subnets, and change their site and description.
  The subnet is checked before it goes to the DC.

### Fixed
- Connecting through Add Connection without a connection name crashed
  the app.

## [0.12.0] - 2026-11-21

### Added
- Right-click a connection in the sidebar to connect, disconnect or edit
  it. Disconnect closes the connection and returns to the welcome page.

### Fixed
- Connecting with a password could crash the app later, for example
  after a disconnect. The connection was freed while still in use.
- Sambervise reconnects by itself when the DC closes an idle
  connection. Searches used to fail with "Can't contact LDAP server"
  until you connected again.
- Searches no longer stall when the AD domain name doesn't lead to the
  DC. Sambervise used to follow LDAP referrals to the domain name.

## [0.11.0] - 2026-11-15

### Added
- Fine-grained password policies on the Domain page. You can create,
  edit, rename and delete them, and choose the users and global
  security groups each one applies to.
- Each policy has the same password and lockout settings as the domain
  policy, plus a precedence. The lowest precedence wins when several
  apply.
- The Users page shows which password policy covers each user.

### Fixed
- Clicking one user or computer after another selected both. A plain
  click now selects only the row clicked. Ctrl and Shift still add to
  the selection.
- A password that breaks the policy now gives the DC's reason, such as
  the minimum length. It used to suggest LDAPS or STARTTLS.

## [0.10.1] - 2026-11-14

### Fixed
- The hint in the value field for a new A or AAAA record now follows
  the zone's own addresses, such as 192.168.1.x. It used to show an
  address from a range reserved for documentation.

## [0.10.0] - 2026-11-14

### Added
- A DNS page in the sidebar for AD-integrated DNS zones. It lists the
  zones and the records in each, with a search box.
- Add, edit and delete A, AAAA, CNAME and PTR records. NS, SOA, MX, SRV
  and TXT records are shown read-only.
- Each DNS change raises the zone's SOA serial, so secondary DNS
  servers pick it up.

## [0.9.0] - 2026-11-14

### Added
- A Domain page in the sidebar. It shows the domain password policy
  and account lockout settings, and lets you change them.
- The Domain page lists which DC holds each FSMO role, with its host
  name and site. A role held by a deleted DC gets a warning.

## [0.8.0] - 2026-11-14

### Added
- A Browse… button beside the container in the New User, New Group,
  New Contact, New Computer and New OU dialogs. It picks from the OUs
  and containers, so you no longer need to type a DN.
- Bulk Add to Group… and Delete for users and computers. Delete asks
  first and skips critical system objects such as Administrator,
  krbtgt and domain controllers.

### Fixed
- A crash when removing a member from a group in the Groups panel,
  such as when the remove button was clicked twice.

## [0.7.1] - 2026-11-14

### Fixed
- Saving a user or contact whose name contains a comma, such as
  "Smith, Bob", no longer fails or renames it wrongly.
- Creating a user, contact, group or computer with a comma or other
  special character in its name now works.
- Group member lists and the Raw LDAP tree now show full names that
  contain a comma.
- Saving a user no longer renames it on the DC when the name is
  unchanged.

## [0.7.0] - 2026-11-11

### Added
- Select several users or computers at once. Ctrl+click adds or removes
  one, and Shift+click selects a range. With more than one selected,
  the detail side shows the count, the bulk actions and a list of the
  selected accounts. Each one has a button to drop it from the
  selection, and Clear Selection drops them all.
- Bulk actions on users: Enable, Disable, Reset Password and Move. On
  computers: Enable, Disable and Move. Each asks first and lists the
  accounts. Bulk actions skip accounts hidden by the search or filters.
- Bulk Reset Password sets one new password on every selected user. "User
  must change password at next logon" is on by default.
- After a bulk action, a failure on one account doesn't stop the rest.
  A report lists each account that failed and why.
- Copy… on a user creates a new user from it. The new user starts in the
  same container and joins the same groups. It also gets the Windows
  profile paths and account options such as "password never expires".
  Paths that contain the old username or `%username%` get the new
  username.

### Fixed
- Moving users or computers now refreshes the Groups panel, so member
  lists show the new location.
- Closing the Create User dialog while the user is still being created
  no longer risks a crash.

## [0.6.0] - 2026-11-10

### Added
- Filter toggles on the Users list: Disabled, Locked and Expired. Each
  toggle narrows the list, so pressing two shows accounts that match
  both. The Computers list gets a Disabled toggle.
- Users whose password has expired get an "Expired" tag in the list.
- Group search also matches the description. Computer search also
  matches the operating system.
- Member Of section on users and computers. It lists the groups the
  account belongs to and its primary group. Remove takes the account out
  of a group. "Add to Group…" opens a searchable list of groups the
  account isn't in yet.
- Membership changes show straight away on both sides. Changing a
  user's or computer's groups reloads the Groups panel. Changing a
  group's members reloads the Users and Computers panels.

### Fixed
- Searching groups now finds a group by its account name when it has
  no display name.
- Searching computers now finds a computer by its description when it
  has no DNS host name.
- The Add Member dialog now finds users by account name when they have
  no display name.
- Search ignores spaces before and after the search text.
- Adding or moving from the Move and Add Member dialogs no longer logs
  a GLib warning as the dialog closes.
- Closing the Add Member dialog while an add is still running no longer
  risks a crash.

## [0.5.0] - 2026-11-09

### Added
- Windows Profile section on users: profile path, logon script, home
  folder and home drive. Leave a field empty to clear it. The home drive
  takes a single letter, such as `H:`, and needs a home folder.
- Lockout status on users. The Account section shows when a user was
  locked out and when the lockout ends. Locked users get a "Locked" tag
  in the list. An Unlock button clears the lockout straight away.
- Refresh button in the header bar, also on F5 and Ctrl+R. It reloads
  every panel from the DC and discards unsaved edits. The selected
  object stays selected. Raw LDAP re-reads the open entry and keeps the
  tree as it is.

### Fixed
- Closing the Move or Add Member dialog no longer logs a GTK warning
  about a missing widget.
- Saving Unix attributes or group changes after the DC connection
  dropped could leave later operations stuck until restart.

## [0.4.0] - 2026-11-08

### Added
- OUs panel: new "OUs" sidebar entry (between Contacts and Raw LDAP)
  that lists the domain root and every OU and container in tree order.
  System containers hidden from ADUC's default view (such as
  `CN=System`) are left out, along with everything beneath them. Select an entry to see its DN, parent and
  raw attributes.
- Create OUs with the "+" button. The new OU goes inside the selected
  container, or at the domain root when nothing is selected.
- Rename OUs and edit their description. Containers such as `CN=Users`
  allow description changes only.
- Move OUs to a new parent, and delete empty OUs with a type-to-confirm
  prompt. Built-in objects such as the Domain Controllers OU can't be
  renamed, moved or deleted.
- "Move…" button beside the DN on users, groups, computers and
  contacts. It opens a searchable list of OUs and containers and moves
  the object there.
- Renaming, moving or deleting an OU reloads the other panels, because
  the DNs of objects beneath it change.

### Fixed
- The app no longer crashes when closing the window.

## [0.3.1] - 2026-11-06

### Fixed
- Users panel: the Unix "Home Directory" field now reads and writes
  `unixHomeDirectory`, the RFC2307 attribute that winbind and sssd use.
  It previously used `homeDirectory`, which is the Windows home folder.
  Linux clients ignored the path, and saving it overwrote the
  user's Windows home share. Users edited with earlier versions may
  have a Unix path in `homeDirectory` and an empty Unix home field.
  Check `homeDirectory` in the Raw LDAP browser and move the path to
  the Unix field if needed.

## [0.3.0] - 2026-05-25

### Added
- Contacts panel: new "Contacts" sidebar entry (between Computers and
  Raw LDAP) for managing mail-enabled `contact` objects — directory
  entries that have email and phone details but no logon account. The
  panel lists contacts under the connection's base DN with a search
  box, opens a detail pane for editing identity, primary mail,
  multi-valued `proxyAddresses` (one per line; use `SMTP:` for the
  primary and `smtp:` for secondaries), telephone numbers (work,
  mobile, fax), and full postal address fields. New contacts are
  created via a "+" toolbar button that opens a dialog defaulting the
  container to `CN=Users,<base>`. A "Delete Contact…" button in a
  Danger Zone section requires typing the contact name to confirm.
- Native packages for Ubuntu 24.04 / Mint 22, Debian 12 / LMDE 6,
  Debian 13 / LMDE 7, AlmaLinux / RHEL 9 and 10, and Fedora, on amd64
  and arm64, installable from the signed package repository
  (`curl -fsSL https://edward-murrell.github.io/packages/setup.sh | sudo sh`).
- Licence text (`COPYING`, GPL-3.0-or-later).

### Fixed
- The Ubuntu 24.04 / Mint 22 package can now be installed, and the
  Debian 12 / LMDE 6 package now starts: previous packages declared the
  wrong OpenLDAP library. Each release now gets its own build with
  correct dependencies.

### Removed
- Ubuntu 22.04 / Mint 21 are no longer supported (libadwaita 1.1 is
  too old).

## [0.2.1] - 2026-05-10

### Changed
- Connect/Edit dialog: the "Probe" button now also performs a bound
  read of the well-known SFU30 idmap location
  (`CN=ypservers,CN=ypServ30,…`) when the dialog has enough auth info
  (Kerberos always; simple-bind needs a Bind DN and password). The
  resolved UID/GID range, any DC-published next-UID/next-GID hints,
  and the source attribution are surfaced in the probe results frame
  alongside the existing RootDSE summary. Bind failures are
  non-fatal — the anonymous RootDSE result is still shown.

## [0.2.0] - 2026-05-06

### Added
- Groups panel: warn before assigning a `gidNumber` to a built-in
  Samba `ID_TYPE_BOTH` group (Domain Admins, Schema Admins, Enterprise
  Admins). Setting `gidNumber` on these collapses their dual
  user/group mapping in `idmap.ldb` and can break Sysvol file
  ownership and share permissions. The dialog explains the breakage
  and recommends nesting a separate "Unix Admins" group instead.
  Detection is by SID RID (512/518/519) so it works on non-English DCs
  where the `cn` is localised.

### Fixed
- Sidebar connection rows: the dot indicating active vs. inactive
  connection now renders correctly on icon themes that don't inherit
  from Adwaita (e.g. Mint-X). `emblem-ok-symbolic` and
  `media-record-symbolic` are now bundled in the GResource icon set.

### Changed
- Application identity renamed from `org.ekm.sambervise` to
  `au.com.codefoundation.Sambervise`. This affects the GTK
  application id, GSettings schema id and path, GResource prefix,
  desktop file name, and About-dialog maintainer/copyright strings.
  **One-time migration:** GSettings preferences (last host, port,
  base DN, TLS toggles) reset to defaults on first run after upgrade,
  because their dconf path changed. Stored connection profiles in
  `~/.config/sambervise/connections.ini` are unaffected.

## [0.1.12] - 2026-04-30

### Added
- Raw LDAP browser: arbitrary filter search box above the tree. Type an
  LDAP filter (e.g. `(sAMAccountName=alice)`) and press Enter to run a
  subtree search rooted at the connection's base DN; matching entries
  appear as a flat list with their full DN, and selecting one opens it
  in the editor pane the same way as the tree view. Esc clears the
  filter and returns to the tree. Results are capped at 500 entries
  with a "truncated" hint so very broad filters don't lock up the UI.
- Raw LDAP browser: the attribute pane is now editable. Each existing
  attribute renders as a name + value entry with a trash button that
  marks the attribute for deletion (struck through; click again to
  undo). An "Add attribute" button appends a fresh row for adding new
  attributes, and "Save Changes" diffs the editor state against the
  loaded entry and emits a single LDAP modify request batching all
  MOD_ADD / MOD_REPLACE / MOD_DELETE operations. Multi-value attributes
  use `; ` as the value separator. After save the entry is re-read so
  the editor reflects DC-side normalisation.
- Connect / Edit Connection dialog: "Probe" button next to host/port
  performs an anonymous LDAP RootDSE read (using the dialog's TLS /
  LDAPS / skip-cert toggles) and surfaces the DC's hostname, default
  naming context, functionality levels, supported LDAP versions and
  supported SASL mechanisms inline. Useful for sanity-checking
  reachability and TLS settings before committing the profile.
- Edit Connection dialog: "About this connection" header button opens a
  popover summarising the saved profile (host:port, base DN, auth mode,
  bind DN for simple auth, transport flags, POSIX UID/GID ranges) so
  the static profile state is visible without scanning every form field.

### Fixed
- Users panel search: typing into the search box used to hide every row
  for any account where `displayName` was unset (a common case in AD).
  The filter array was NULL-terminated and iterated via `for (...;
  fields[i]; ...)`, so a NULL `displayName` at index 0 short-circuited
  the loop before any field was compared. The filter now iterates by
  count and skips NULL fields explicitly.

## [0.1.11] - 2026-04-28

### Added
- Computer detail panel: editable Service Principal Names section.
  Existing SPNs are listed with per-row remove buttons; a new SPN can
  be added via an entry + Add button (or Enter). Changes are staged
  locally and applied with "Save SPNs", which issues a single LDAP
  `MOD_REPLACE` against `servicePrincipalName`.
- Safety guard: when the selected computer has `pwdLastSet == 0`
  (created but never joined the domain), the SPN editor is disabled
  and a warning explains that the account must be initialized before
  SPNs can be registered — the directory accepts the modify, but the
  resulting SPN is non-functional without key material.

### Fixed
- Connect dialog: the "Discover" button now suggests a Base DN derived from
  the entered domain even when SRV discovery fails (no `_ldap._tcp.dc._msdcs`
  records, DNS error, etc.). Previously the suggestion was only filled on
  the success path, so users with a valid domain but no AD SRV records got
  an error and an empty Base DN field. The Base DN is filled when Discover
  is clicked rather than when it completes.

## [0.1.10] - 2026-04-26

### Added
- Bottom status bar showing the active connection at a glance: server
  (`host:port`), bound identity (the Kerberos principal read from the
  local credential cache via libkrb5, e.g.
  `Authentication: Kerberos (alice@EXAMPLE.COM)`; the bind DN for simple
  auth), and the resolved POSIX UID/GID range with source attribution.
  Only visible while connected.

### Build
- New build dependency on `libkrb5-dev` (and `libkrb5-3` at runtime) so
  the status bar can read the principal from the default credential
  cache.

### Changed
- The UID/GID range strip previously shown at the top of the Users and
  Groups panels has moved into the new window-level status bar, so the
  same information is visible regardless of which panel is open.

## [0.1.9] - 2026-04-26

### Added
- About dialog: a hamburger menu was added to the window header bar with
  an "About Sambervise" entry that opens an `AdwAboutWindow` showing the
  application name, version, license (GPL-3.0), website and issue
  tracker links.

### Changed
- Raw LDAP browser: leaf entries no longer show a tree expander arrow.
  The browser now reads the `hasSubordinates` operational attribute
  alongside each entry's user attributes and suppresses the expander on
  entries the DC reports as childless. Entries where the attribute is
  absent or unparseable still get an expander so they remain
  explorable.

## [0.1.8] - 2026-04-25

### Changed
- Raw LDAP browser: children of each container are now sorted
  alphabetically by label (case-insensitive). Previously they appeared
  in whatever order the DC returned them, which made navigating large
  containers like `CN=Users` slow.

## [0.1.7] - 2026-04-25

### Added
- POSIX UID/GID range fields in the Add/Edit Connection dialog. A new
  collapsible "POSIX UID/GID ranges" section lets you configure the
  per-profile uid-min/uid-max/gid-min/gid-max range without hand-editing
  `connections.ini`. Leaving a field at 0 keeps the built-in default
  (10000–29999). When editing an existing profile, the dialog also shows
  the effective range and where the values came from (profile config or
  defaults).
- Status row at the top of the Users and Groups panels showing the
  resolved UID/GID range for the active connection, plus the DC's
  `msSFU30MaxUidNumber`/`MaxGidNumber` "next hint" values when published,
  and a source attribution string. Populated automatically on connect
  (one DC probe, cached for the session).

## [0.1.6] - 2026-04-25

### Added
- Edit connection profile: a pencil icon on each sidebar profile row opens
  an "Edit Connection" dialog pre-populated from the saved profile. Save
  persists the change to `connections.ini` without attempting to connect.
  Renaming a profile cleanly replaces the old entry. If the edited
  profile is currently active, a toast confirms the changes apply on the
  next connect.

### Fixed
- "Raw LDAP" sidebar entry and the new edit-connection pencil now display
  correctly under icon themes that don't inherit from Adwaita (e.g.
  Mint-X). The two symbolic icons (`view-list-bullet-symbolic`,
  `document-edit-symbolic`) are bundled in the app's GResource and
  registered with the default `GtkIconTheme` at startup, so they render
  regardless of the active icon theme.

## [0.1.5] - 2026-04-25

### Added
- Raw LDAP browser panel: a "Raw LDAP" entry in the sidebar (under
  Computers) opens a tree view of the directory rooted at the connection's
  base DN. Each container is expanded lazily with a one-level LDAP search;
  selecting any entry shows its full attribute dump in the right pane,
  using the same renderer as the users/groups/computers detail views.
  Read-only for this release.

## [0.1.4] - 2026-04-24

### Added
- Live UID/GID collision detection: as you type a uidNumber or gidNumber on
  the user/group detail pane, sambervise probes the DC (debounced ~350 ms)
  and shows an inline warning naming the conflicting object(s) when the
  value is already in use elsewhere. The current object is excluded from
  the search so editing without changing the value is silent.
- "Suggest" button next to each UID/GID entry: scans the configured POSIX
  range on the DC and fills the field with the lowest unused integer.
  Range comes from per-profile config in `connections.ini`, optionally
  enriched by the DC's published `msSFU30MaxUidNumber/MaxGidNumber` hints.

## [0.1.3] - 2026-04-24

### Added
- Create computer: "+" button on the computers panel opens a dialog for
  computer name (auto-derives `sAMAccountName=<name>$`), DNS hostname,
  description, and container DN (defaults to `CN=Computers,<base>`). New
  accounts are created with `userAccountControl=WORKSTATION_TRUST_ACCOUNT |
  ACCOUNTDISABLE`.
- Delete computer: "Delete Computer…" button in a Danger Zone section on the
  computer detail page; type-to-confirm modal requires the account name
  (including the trailing `$`).

## [0.1.2] - 2026-04-22

### Added
- Create user: "+" button on the users panel opens a dialog for sAMAccountName,
  first/last/full name and container DN (defaults to `CN=Users,<base>`). New
  accounts are created disabled with no password; password is set from the
  detail page afterwards.
- Delete user: "Delete User…" button in a Danger Zone section on the user
  detail page; opens a type-to-confirm modal that requires the user's
  sAMAccountName before the destructive button activates.
- Create group: "+" button on the groups panel opens a dialog for group name,
  description, scope (Global / Domain Local / Universal), type (Security /
  Distribution) and container DN (defaults to `CN=Users,<base>`).
- Delete group: "Delete Group…" button in a Danger Zone section on the group
  detail page; type-to-confirm modal requires the group's sAMAccountName.
- Computers panel: browse computer accounts with search, view OS details
  (operatingSystem, version, service pack), Service Principal Names, and the
  full LDAP attribute dump.
- Editing of computer description, dNSHostName, and enabled/disabled state.
- `SbvComputer` model type and `sbv-computers-backend` async LDAP operations.
- Per-profile POSIX UID/GID range configuration in `connections.ini`
  (`uid-min`, `uid-max`, `gid-min`, `gid-max`) for upcoming Unix-attribute
  collision detection and auto-assignment.
- Backend helper that reads the DC's `msSFU30MaxUidNumber` /
  `msSFU30MaxGidNumber` hints when present.
- Model unit tests for `SbvComputer` and the new idmap-hints helper.

## [0.1.1] - prior release

### Added
- Display of extended LDAP attributes and Unix (RFC2307) parameters for
  users and groups.
- Debian packaging via CPack with `postinst`/`postrm` for GSettings schema
  compilation.

## [0.1.0] - initial release

### Added
- User management: list, edit names/contact details, enable/disable,
  reset password, and configure password policy.
- Group management: list, view members, add/remove members.
- Multiple connection profiles stored in `~/.config/sambervise/connections.ini`.
- Kerberos (GSSAPI) and simple-bind authentication.
- Automatic DC discovery via DNS SRV records.
- LDAPS and STARTTLS support.
