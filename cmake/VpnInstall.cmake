# What `cmake --install` puts beside the programs (vpn_add_program installs those to bin/):
# - the systemd units, with ExecStart pointing at the install prefix's bin/
# - the example configs, as documentation. Nothing is installed into /etc.
# - the polkit rule 50-useless-vpn.rules (docs/install.md §4), see below

include(GNUInstallDirs)

# systemd looks in /usr/local/lib/systemd/system, so the default prefix needs no extra step.
# Always lib/, not CMAKE_INSTALL_LIBDIR: systemd doesn't search lib64/ or multiarch folders.
set(VPN_SYSTEMD_UNIT_DIR "lib/systemd/system" CACHE STRING
    "Where to install the systemd units; relative paths are under the install prefix")
set(VPN_EXAMPLE_DIR "${CMAKE_INSTALL_DATAROOTDIR}/doc/useless-vpn")

foreach (unit vpn-server.service vpn-client.service)
    install(CODE "
        set(VPN_UNIT_SOURCE \"${CMAKE_SOURCE_DIR}/config/${unit}\")
        set(VPN_UNIT_DIR \"${VPN_SYSTEMD_UNIT_DIR}\")
        set(VPN_UNIT_WORK \"${CMAKE_BINARY_DIR}/install-units\")
        include(\"${CMAKE_SOURCE_DIR}/cmake/install_unit.cmake\")
    ")
endforeach()

install(FILES config/server.conf.example config/client.conf.example
        DESTINATION ${VPN_EXAMPLE_DIR})

# The polkit rule lets the group vpnusers run `pkexec /usr/local/bin/vpn-client -c
# /etc/vpnclient/client.conf [-v]` without a password. Older polkit versions read rules only from
# /etc/polkit-1/rules.d (the admin's own) and /usr/share/polkit-1/rules.d (for installed
# software), so for the prefixes /usr and /usr/local it goes to /usr/share/polkit-1/rules.d. For
# any other prefix it stays under the prefix, where polkit doesn't look: the rule names
# /usr/local/bin/vpn-client and wouldn't match those programs anyway. The prefix is only known at
# install time, because `cmake --install --prefix` can change it.
set(VPN_POLKIT_RULES_DIR "" CACHE STRING
    "Where to install the polkit rule; empty: /usr/share/polkit-1/rules.d for the prefixes /usr and /usr/local, else <prefix>/share/polkit-1/rules.d. Relative paths are under the prefix")
install(CODE "
    set(rules_dir \"${VPN_POLKIT_RULES_DIR}\")
    if (NOT rules_dir)
        if (CMAKE_INSTALL_PREFIX STREQUAL \"/usr\" OR CMAKE_INSTALL_PREFIX STREQUAL \"/usr/local\")
            set(rules_dir /usr/share/polkit-1/rules.d)
        else()
            set(rules_dir share/polkit-1/rules.d)
        endif()
    endif()
    if (NOT IS_ABSOLUTE \"\${rules_dir}\")
        set(rules_dir \"\${CMAKE_INSTALL_PREFIX}/\${rules_dir}\")
    endif()
    file(INSTALL DESTINATION \"\${rules_dir}\" TYPE FILE
         PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ
         FILES \"${CMAKE_SOURCE_DIR}/config/50-useless-vpn.rules\")
")
