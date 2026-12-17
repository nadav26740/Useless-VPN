# What `cmake --install` puts beside the programs (vpn_add_program installs those to bin/):
# - the systemd units, with ExecStart pointing at the install prefix's bin/
# - the example configs, as documentation. Nothing is installed into /etc.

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
