Name:           sambervise
Version:        %{pkg_version}
Release:        1%{?dist}
Summary:        GTK 4 GUI for administering Samba 4 Active Directory Domain Controllers

License:        GPL-3.0-or-later
URL:            https://github.com/edward-murrell/sambervise
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake >= 3.18
BuildRequires:  ninja-build
BuildRequires:  gcc
BuildRequires:  pkgconfig(gtk4)
BuildRequires:  pkgconfig(libadwaita-1) >= 1.2
BuildRequires:  pkgconfig(krb5)
BuildRequires:  openldap-devel
BuildRequires:  krb5-devel
BuildRequires:  glib2-devel
BuildRequires:  desktop-file-utils

# The SASL GSSAPI mechanism is dlopen()ed by libldap for Kerberos binds, so
# rpm's automatic soname dependencies can't see it.
Requires:       cyrus-sasl-gssapi

%description
Sambervise is a graphical tool for remotely managing users, groups,
computer accounts and contacts on Samba 4 Active Directory Domain
Controllers. It talks to one or more DCs over LDAP/LDAPS, authenticating
with Kerberos (GSSAPI) or a simple bind, and can discover DCs through
DNS SRV records.

It makes no changes to the local machine and needs no local elevated
privileges.

%prep
%autosetup

%build
%cmake -G Ninja
%cmake_build

%install
%cmake_install

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/au.com.codefoundation.Sambervise.desktop
%ctest

%files
%license COPYING
%{_bindir}/sambervise
%{_datadir}/applications/au.com.codefoundation.Sambervise.desktop
%{_datadir}/glib-2.0/schemas/au.com.codefoundation.Sambervise.gschema.xml
%dir %{_docdir}/%{name}
%{_docdir}/%{name}/CHANGELOG.md

%changelog
* Sun Dec 13 2026 Edward Murrell <edward@murrell.co.nz> - 0.18.0-1
- Add a read-only Permissions view for users, groups, computers,
  contacts, OUs and Raw LDAP entries.

* Fri Dec 11 2026 Edward Murrell <edward@murrell.co.nz> - 0.17.0-1
- Add a Deleted Objects page that restores deleted objects.
- DNS: make a record dynamic or static. Edits keep it as it was.
- Raise ADUC's next UID or GID when a UID or GID is saved.
- Fix the container picker freeing its caller's data too early.

* Fri Dec 11 2026 Edward Murrell <edward@murrell.co.nz> - 0.16.0-1
- Change the primary group, and copy it with Copy User.
- Add Inactive, Old password and No DNS filters to Users and Computers.
- DNS: add the PTR with a new record, edit the SOA and set zone aging.
- Raw LDAP: edit values one by one, read SIDs and GUIDs, save filters.
- Use the user's PSO for lockout end times. Warn when there's no ticket.

* Thu Dec 10 2026 Edward Murrell <edward@murrell.co.nz> - 0.15.0-1
- Edit MX, SRV, TXT and NS records, and create and delete DNS zones.
- Add a Mail section to groups for distribution lists.
- Let groups take contacts and other groups as members.
- Add a Replication page showing each partner link's status.

* Fri Nov 27 2026 Edward Murrell <edward@murrell.co.nz> - 0.14.0-1
- Read hostadmin's ID mapping record for UID and GID ranges.
- Warn on rid domains that hosts ignore uidNumber and gidNumber.
- Find the next free UID and GID that ADUC stores on the DC.
- Sort the Users, Groups, Computers and Contacts lists by name.

* Sun Nov 22 2026 Edward Murrell <edward@murrell.co.nz> - 0.13.0-1
- Add a Sites page to view, create, edit and delete sites and subnets.
- Fix a crash when connecting without a connection name.

* Sat Nov 21 2026 Edward Murrell <edward@murrell.co.nz> - 0.12.0-1
- Add a right-click menu on connections with Connect, Disconnect and Edit.
- Fix a crash after connecting with a password.
- Reconnect when the DC closes an idle connection.
- Stop following LDAP referrals.

* Sun Nov 15 2026 Edward Murrell <edward@murrell.co.nz> - 0.11.0-1
- Add fine-grained password policies to the Domain page.
- Show each user's password policy on the Users page.

* Sat Nov 14 2026 Edward Murrell <edward@murrell.co.nz> - 0.10.1-1
- Base the A and AAAA value hint on the zone's own addresses.

* Sat Nov 14 2026 Edward Murrell <edward@murrell.co.nz> - 0.10.0-1
- Add a DNS page to browse AD-integrated zones and records.
- Add, edit and delete A, AAAA, CNAME and PTR records.

* Sat Nov 14 2026 Edward Murrell <edward@murrell.co.nz> - 0.9.0-1
- Add a Domain page to view and edit the password and lockout policy.
- Show the DC that holds each FSMO role on the Domain page.

* Sat Nov 14 2026 Edward Murrell <edward@murrell.co.nz> - 0.8.0-1
- Add a Browse button to pick the container in the create dialogs.
- Add bulk Add to Group and Delete for users and computers.
- Fix a crash when removing a group member in the Groups panel.

* Sat Nov 14 2026 Edward Murrell <edward@murrell.co.nz> - 0.7.1-1
- Fix renaming and creating objects whose names contain a comma or
  other special character.
- Show full names containing a comma in group members and the Raw
  LDAP tree.

* Wed Nov 11 2026 Edward Murrell <edward@murrell.co.nz> - 0.7.0-1
- Add multi-select and bulk Enable, Disable, Reset Password and Move
  for users, and bulk Enable, Disable and Move for computers.
- Add Copy for users: create a new user from an existing one, with its
  container, groups, profile paths and account options.
- Refresh the Groups panel after moving users or computers.

* Tue Nov 10 2026 Edward Murrell <edward@murrell.co.nz> - 0.6.0-1
- Add Disabled, Locked and Expired filters to the Users list, and a
  Disabled filter to the Computers list.
- Tag users whose password has expired.
- Add a Member Of section to users and computers, with Add to Group
  and Remove.
- Fix search missing groups, computers and users with empty fields.
- Fix a warning and a possible crash when closing the Move and Add
  Member dialogs.

* Mon Nov 09 2026 Edward Murrell <edward@murrell.co.nz> - 0.5.0-1
- Add the Windows Profile section to users: profile path, logon script,
  home folder and home drive.
- Show user lockout status and add an Unlock button.
- Add a Refresh button (F5) that reloads from the DC and discards
  unsaved edits.
- Fix operations hanging after the DC connection dropped.
- Fix a warning when closing the Move and Add Member dialogs.

* Sun Nov 08 2026 Edward Murrell <edward@murrell.co.nz> - 0.4.0-1
- Add the OUs panel: create, rename, move and delete organisational units.
- Move users, groups, computers and contacts between containers.
- Fix a crash when closing the window.

* Fri Nov 06 2026 Edward Murrell <edward@murrell.co.nz> - 0.3.1-1
- Store the Unix home directory in unixHomeDirectory, not homeDirectory.

* Tue Nov 03 2026 Edward Murrell <edward@murrell.co.nz> - 0.3.0-1
- Native RPM packaging.
