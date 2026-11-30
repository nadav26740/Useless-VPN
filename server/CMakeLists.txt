add_executable(vpn-server
    src/main.c
)
target_link_libraries(vpn-server PRIVATE vpn_common vpn_os Threads::Threads)
install(TARGETS vpn-server RUNTIME DESTINATION bin)
