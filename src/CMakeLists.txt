# ── GResource bundle ─────────────────────────────────────────────────────────

set(GRESOURCE_XML ${CMAKE_SOURCE_DIR}/data/sambervise.gresource.xml)
set(GRESOURCE_C   ${CMAKE_CURRENT_BINARY_DIR}/sambervise-resources.c)

add_custom_command(
    OUTPUT  ${GRESOURCE_C}
    COMMAND ${GLIB_COMPILE_RESOURCES}
            --target=${GRESOURCE_C}
            --sourcedir=${CMAKE_SOURCE_DIR}/data
            --c-name sambervise
            --generate-source
            ${GRESOURCE_XML}
    DEPENDS ${GRESOURCE_XML}
            ${CMAKE_SOURCE_DIR}/data/ui/window.ui
            ${CMAKE_SOURCE_DIR}/data/ui/connect-dialog.ui
            ${CMAKE_SOURCE_DIR}/data/icons/scalable/actions/document-edit-symbolic.svg
            ${CMAKE_SOURCE_DIR}/data/icons/scalable/actions/view-list-bullet-symbolic.svg
            ${CMAKE_SOURCE_DIR}/data/icons/scalable/actions/folder-symbolic.svg
    COMMENT "Compiling GResources"
)


# ── Main executable ───────────────────────────────────────────────────────────

add_executable(sambervise
    main.c
    sbv-app.c
    sbv-error.c
    model/sbv-user.c
    model/sbv-group.c
    model/sbv-computer.c
    model/sbv-contact.c
    model/sbv-profile.c
    model/sbv-ldap-node.c
    model/sbv-ou.c
    model/sbv-search.c
    model/sbv-domain.c
    model/sbv-dns-record.c
    model/sbv-site.c
    model/sbv-idmap-record.c
    model/sbv-mail.c
    model/sbv-repl.c
    model/sbv-deleted.c
    model/sbv-security.c
    model/sbv-attr-format.c
    backend/sbv-connection.c
    backend/sbv-dns.c
    backend/sbv-profiles.c
    backend/sbv-queries.c
    backend/sbv-krb.c
    backend/sbv-users-backend.c
    backend/sbv-groups-backend.c
    backend/sbv-computers-backend.c
    backend/sbv-contacts-backend.c
    backend/sbv-idmap-hints.c
    backend/sbv-collisions.c
    backend/sbv-ldap-browse.c
    backend/sbv-probe.c
    backend/sbv-dn.c
    backend/sbv-ou-backend.c
    backend/sbv-bulk.c
    backend/sbv-domain-backend.c
    backend/sbv-pso-backend.c
    backend/sbv-dnszone-backend.c
    backend/sbv-sites-backend.c
    backend/sbv-repl-backend.c
    backend/sbv-deleted-backend.c
    backend/sbv-security-backend.c
    ui/sbv-window.c
    ui/sbv-connect-dialog.c
    ui/sbv-password-dialog.c
    ui/sbv-users-panel.c
    ui/sbv-groups-panel.c
    ui/sbv-computers-panel.c
    ui/sbv-contacts-panel.c
    ui/sbv-create-user-dialog.c
    ui/sbv-create-group-dialog.c
    ui/sbv-create-computer-dialog.c
    ui/sbv-create-contact-dialog.c
    ui/sbv-ldap-panel.c
    ui/sbv-ou-row.c
    ui/sbv-ous-panel.c
    ui/sbv-domain-panel.c
    ui/sbv-policy-form.c
    ui/sbv-pso-dialog.c
    ui/sbv-dns-panel.c
    ui/sbv-sites-panel.c
    ui/sbv-repl-panel.c
    ui/sbv-deleted-panel.c
    ui/sbv-security-dialog.c
    ui/sbv-site-dialog.c
    ui/sbv-create-ou-dialog.c
    ui/sbv-move-dialog.c
    ui/sbv-member-of.c
    ui/sbv-bulk-ui.c
    ui/sbv-message-dialog.c
    ${GRESOURCE_C}
)

target_include_directories(sambervise PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_compile_definitions(sambervise PRIVATE
    PACKAGE_VERSION="${PROJECT_VERSION}"
)

target_link_libraries(sambervise PRIVATE
    PkgConfig::GTK4
    PkgConfig::ADW
    PkgConfig::KRB5
    ${LDAP_LIB}
    ${LBER_LIB}
)

install(TARGETS sambervise RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
