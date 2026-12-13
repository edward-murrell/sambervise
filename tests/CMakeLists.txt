set(TEST_COMMON
    ${CMAKE_SOURCE_DIR}/src/sbv-error.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-user.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-group.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-computer.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-contact.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-ou.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-search.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-domain.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-dns-record.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-site.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-idmap-record.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-mail.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-repl.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-attr-format.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-deleted.c
    ${CMAKE_SOURCE_DIR}/src/model/sbv-security.c
    ${CMAKE_SOURCE_DIR}/src/backend/sbv-dn.c
    ${CMAKE_SOURCE_DIR}/src/backend/sbv-queries.c
)

foreach(T users groups computers contacts ous dn search domain dns sites idmap-record repl attr queries deleted security)
    add_executable(test-${T} test-${T}.c ${TEST_COMMON})
    target_include_directories(test-${T} PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(test-${T} PRIVATE
        PkgConfig::GTK4
        PkgConfig::ADW
        ${LDAP_LIB}
        ${LBER_LIB}
    )
    add_test(NAME ${T} COMMAND test-${T})
endforeach()

# idmap test pulls in the connection backend so it can link sbv-idmap-hints.
add_executable(test-idmap
    test-idmap.c
    ${TEST_COMMON}
    ${CMAKE_SOURCE_DIR}/src/model/sbv-profile.c
    ${CMAKE_SOURCE_DIR}/src/backend/sbv-idmap-hints.c
    ${CMAKE_SOURCE_DIR}/src/backend/sbv-connection.c
)
target_include_directories(test-idmap PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test-idmap PRIVATE
    PkgConfig::GTK4
    PkgConfig::ADW
    ${LDAP_LIB}
    ${LBER_LIB}
)
add_test(NAME idmap COMMAND test-idmap)

# krb test reads and writes a temporary credential cache.
add_executable(test-krb
    test-krb.c
    ${CMAKE_SOURCE_DIR}/src/backend/sbv-krb.c
    ${CMAKE_SOURCE_DIR}/src/backend/sbv-dn.c
)
target_include_directories(test-krb PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(test-krb PRIVATE PkgConfig::GTK4 PkgConfig::KRB5)
add_test(NAME krb COMMAND test-krb)
