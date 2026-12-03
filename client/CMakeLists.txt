vpn_add_library(vpn_client_core vpn_common vpn_loop vpn_os)
vpn_add_program(vpn-client GLOBS src/main.cpp LIBS vpn_client_core)
