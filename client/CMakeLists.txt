add_executable(vpn-client
    src/main.c
)
target_link_libraries(vpn-client PRIVATE vpn_common vpn_os Threads::Threads)
install(TARGETS vpn-client RUNTIME DESTINATION bin)
