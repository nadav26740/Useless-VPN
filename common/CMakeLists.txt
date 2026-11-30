add_library(vpn_common STATIC
    src/error.c
    src/log.c
    src/buffer.c
    src/crypto.c
    src/replay.c
    src/keys.c
    src/packet.c
    src/tun_config.c
    src/control_msg.c
    src/handshake.c
    src/framing.c
    src/atomic_file.c
    src/ini.c
    src/keyfile.c
    src/line_proto.c
    src/bundle.c
    src/bridge.c
    src/line_server.c
)
target_include_directories(vpn_common PUBLIC include)
target_link_libraries(vpn_common PUBLIC PkgConfig::SODIUM PkgConfig::LIBUV Threads::Threads)
