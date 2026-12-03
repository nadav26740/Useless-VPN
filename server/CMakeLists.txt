vpn_add_library(vpn_server_core vpn_common vpn_loop vpn_os)
vpn_add_program(vpn-server GLOBS src/main.cpp LIBS vpn_server_core)
