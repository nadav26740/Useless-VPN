# common/*.cpp is compiled into both tools.
vpn_add_program(vpnctl       GLOBS vpnctl/*.cpp common/*.cpp       LIBS vpn_common)
vpn_add_program(vpnserverctl GLOBS vpnserverctl/*.cpp common/*.cpp LIBS vpn_common)
