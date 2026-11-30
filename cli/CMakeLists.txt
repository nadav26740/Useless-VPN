add_executable(vpnctl
    src/vpnctl.c
)
target_link_libraries(vpnctl PRIVATE vpn_common)

add_executable(vpnserverctl
    src/vpnserverctl.c
)
target_link_libraries(vpnserverctl PRIVATE vpn_common)

install(TARGETS vpnctl vpnserverctl RUNTIME DESTINATION bin)
