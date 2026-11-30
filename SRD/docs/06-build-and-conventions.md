# 06 Build and conventions

## 1. Repository layout

```
final-project/
├── CLAUDE.md  README.md           # Claude Code instructions (must stay at the root) and project front page
├── CMakeLists.txt                 # top level
├── SRD/                           # requirements and design, read-only for implementation
│   ├── TODO.md                    # implementation plan
│   ├── systemflow.mermaid         # protocol flow
│   ├── docs/                      # specifications (this folder)
│   ├── client/                    # client-flow-full/summary.mermaid, uml/*.mermaid
│   └── server/                    # server-flow-full/summary.mermaid, uml/*.mermaid
├── config/
│   ├── client.conf.example   vpn-client.service
│   └── server.conf.example   vpn-server.service
├── common/                        # static lib vpn_common: protocol, crypto, codecs, INI, key files, logger, Bridge, LineServer
│   ├── CMakeLists.txt
│   ├── include/vpn/*.h            # public headers
│   └── src/*.c
├── os/                            # static lib vpn_os: TUN, netlink (libmnl), nftables (libnftnl), sysctl, StateFile
│   ├── CMakeLists.txt
│   ├── include/vpn/os/*.h
│   └── src/*.c
├── client/                        # executable vpn-client (code only)
│   ├── CMakeLists.txt
│   └── src/{main,supervisor,control_server,...}.c / .h
├── server/                        # executable vpn-server (code only)
│   ├── CMakeLists.txt
│   └── src/*.c / .h
├── cli/                           # executables vpnctl and vpnserverctl
│   ├── CMakeLists.txt
│   └── src/{vpnctl,vpnserverctl,line_client}.c
└── tests/
    ├── CMakeLists.txt
    ├── test_main.h                # tiny assert harness, no external framework
    ├── unit/test_*.c
    └── e2e/run.sh  run_server.sh  # network-namespace end-to-end tests, need root
```

## 2. Dependencies

| Library | Minimum | Debian / Ubuntu | Fedora |
|---|---|---|---|
| libuv | 1.44 | `libuv1-dev` | `libuv-devel` |
| libsodium | 1.0.18 | `libsodium-dev` | `libsodium-devel` |
| libmnl | 1.0.4 | `libmnl-dev` | `libmnl-devel` |
| libnftnl | 1.1.5 | `libnftnl-dev` | `libnftnl-devel` |
| pthreads | | (libc) | (libc) |
| Tools | | `build-essential cmake pkg-config` | `gcc cmake pkgconf` |

`vpn_common` links libsodium and libuv. `vpn_os` links libmnl and libnftnl, and also contains the shared StateFile. `vpn-client` and `vpn-server` link both libraries plus pthreads. `vpnctl` links `vpn_common` (keygen, bundle import) with plain blocking sockets. `vpnserverctl` links only `vpn_common` (line protocol helpers).

## 3. CMake

Top-level `CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.20)
project(vpn VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
add_compile_definitions(_GNU_SOURCE)
add_compile_options(-pedantic -Wall -Wextra -Wshadow -Wconversion -Wstrict-prototypes)

option(VPN_BUILD_TESTS "Build unit tests" ON)
option(VPN_SANITIZERS  "Enable ASan and UBSan in Debug builds" ON)
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_definitions(VPN_TEST_MODE)     # server test flags, SRD/docs/07-test-server.md
endif()
if (VPN_SANITIZERS AND CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBUV    REQUIRED IMPORTED_TARGET libuv>=1.44)
pkg_check_modules(SODIUM   REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
pkg_check_modules(LIBMNL   REQUIRED IMPORTED_TARGET libmnl)
pkg_check_modules(LIBNFTNL REQUIRED IMPORTED_TARGET libnftnl)
find_package(Threads REQUIRED)

add_subdirectory(common)
add_subdirectory(os)
add_subdirectory(client)
add_subdirectory(server)
add_subdirectory(cli)
if (VPN_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
```

`_GNU_SOURCE` is needed for `accept4`, `SOCK_CLOEXEC` and the netlink headers under strict C11. Each subdirectory defines its target and links with `target_link_libraries(<t> PRIVATE vpn_common PkgConfig::...)`. Unit tests register with `add_test(NAME <name> COMMAND <exe>)`.

**Commands**
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug     # or Release (-O2 -DNDEBUG)
cmake --build build -j
ctest --test-dir build --output-on-failure
sudo tests/e2e/run.sh build                      # client end to end, root needed
sudo tests/e2e/run_server.sh build               # multi-client server end to end, root needed
```

## 4. Coding conventions

These follow the style of the owner's existing networking libraries.

- **Formatting:** tabs for indentation, Allman braces, no lines longer than 100 columns.
- **Comparisons:** constant on the left (`NULL == ptr`, `0 > fd`, `VPN_OK != rc`).
- **Names:**
  - Functions: `PREFIX_PascalCase`, e.g. `PKT_Seal`, `TUN_Open`.
  - Types: `snake_case_t`, e.g. `packet_codec_t`.
  - Macros and enum values: `UPPER_SNAKE`.
  - Files: `snake_case.c/.h`.
  - Header guards: `VPN_<FILE>_H`.
- **Opaque objects:** the struct is defined only in its `.c` file. The API is `PREFIX_Create(...) → T*` (NULL on failure) and `PREFIX_Destroy(T*)` (NULL-safe), plus methods taking `T* self` first.
- **Interfaces:** `typedef struct { int (*open)(void* self, ...); ...; } i_transport_vtbl_t;` and `typedef struct { const i_transport_vtbl_t* vtbl; void* self; } i_transport_t;`. Concrete classes provide `TCPT_AsTransport(tcp_transport_t*) → i_transport_t`.
- **Errors:** `typedef enum { VPN_OK = 0, VPN_EINVAL = -1, VPN_ENOMEM = -2, VPN_EIO = -3, VPN_EPROTO = -4, VPN_ETIMEOUT = -5, VPN_ECRYPTO = -6, VPN_ECLOSED = -7, VPN_EBUSY = -8, VPN_EAGAIN = -9 } vpn_err_t;` in `vpn/error.h`, with `VPN_StrError()`.
- **Doc comments:** every public function has a doxygen header in its `.h` covering what it does, `@param` for each parameter, `@return` and failure cases. Static helpers are declared at the top of the `.c` file and get a short doxygen comment.
- **Ownership:** a function that takes ownership says so in `@param`. Buffers from `BufferPool` go back to the pool exactly once.
- **Memory:** no VLAs, and no `malloc` in the per-packet path (use the pool). Check every return value.
- **Secrets:** keys live only in `SessionKeys`, `ClientKeyPair` and temporaries, and are zeroized with `sodium_memzero` on destroy and on every early return.
- **Globals:** no mutable globals. Configuration and dependencies are passed in through `Create` functions (dependency injection from `main`).
- **Threads:** only `ThreadBridge` and the logger are touched by both threads. Never call a `uv_*` function on a handle from the other thread's loop. `uv_async_send` is the only exception.

## 5. Module prefix table

| Module (UML class) | Prefix | Files | Target |
|---|---|---|---|
| Error codes | `VPN_` | `vpn/error.h` | common |
| ILogger, FileLogger, StderrLogger | `LOG_` | `vpn/log.h` | common |
| ICrypto, SodiumCrypto, HKDF | `CRYPTO_` | `vpn/crypto.h` | common |
| PacketBuffer, BufferPool | `BUF_` | `vpn/buffer.h` | common |
| PacketHeader, PacketCodec | `PKT_` | `vpn/packet.h` | common |
| SessionKeys | `KEYS_` | `vpn/keys.h` | common |
| ReplayWindow | `REPLAY_` | `vpn/replay.h` | common |
| ControlMessage, ControlType | `CTRL_` | `vpn/control_msg.h` | common |
| ClientHello, ServerHello, HandshakeCodec | `HS_` | `vpn/handshake.h` | common |
| TcpFramer, UdpFramer | `FRAME_` | `vpn/framing.h` | common |
| INI parser | `INI_` | `vpn/ini.h` | common |
| Key files, base64, fingerprint | `KEYFILE_` | `vpn/keyfile.h` | common |
| App (composition root) | `main()` | `main.c` | client |
| Supervisor | `SUP_` | `supervisor.c` | client |
| ClientKeyPair | uses `KEYFILE_` | `establisher.c` | client |
| ControlServer (command table on LineServer), ControlCommand | `CTLSRV_` | `control_server.c` | client |
| IFingerprintPrompt, TtyPrompt, ControlSocketPrompt | `PROMPT_` | `prompt.c` | client |
| Settings, SettingsRegistry, SettingDescriptor, IConfigStore, IniConfigStore | `SET_` | `settings.c` | client |
| KnownHostsStore | `KNOWN_` | `known_hosts.c` | client |
| BackoffPolicy | `BACKOFF_` | `backoff.c` | client |
| NetworkSetup | `NETSETUP_` | `network_setup.c` | client |
| IRouteManager, NetlinkRouteManager | `ROUTE_` | `route.c` | client |
| IDnsManager, ResolvConfDns | `DNS_` | `dns.c` | client |
| IKillSwitch, NftKillSwitch | `KILLSW_` | `killswitch.c` | client |
| NetworkThread, NetEngine | `ENGINE_` | `net_engine.c` | client |
| SessionEstablisher, Session | `EST_` | `establisher.c` | client |
| OutgoingModule | `OUT_` | `outgoing.c` | client |
| IncomingModule | `IN_` | `incoming.c` | client |
| ControlModule, LivenessMonitor, RekeyManager, UDP switch | `CTLMOD_` | `control_module.c` | client |
| Sender | `SEND_` | `sender.c` | client |
| ITransport, TransportManager | `TRANS_` | `transport.c` | client |
| TcpTransport | `TCPT_` | `tcp_transport.c` | client |
| UdpTransport | `UDPT_` | `udp_transport.c` | client |
| TunConfig | `TUNCFG_` | `vpn/tun_config.h` | common |
| Bundle reader/writer | `BUNDLE_` | `vpn/bundle.h` | common |
| Line protocol helpers (control and admin sockets) | `LINE_` | `vpn/line_proto.h` | common |
| Bridge: generic thread bridge (UML ThreadBridge on the client, ServerBridge on the server; each program only defines its message types) | `BRIDGE_` | `vpn/bridge.h` | common |
| LineServer: Unix-socket text-line server with a command table, used by ControlServer and AdminServer | `LINESRV_` | `vpn/line_server.h` | common |
| StateFile: record and undo network changes, used by NetworkSetup and ServerNetworkSetup | `STATE_` | `vpn/os/state_file.h` | os |
| LinuxTun (ITunDevice) | `TUN_` | `vpn/os/tun.h` | os |
| Netlink helpers (links, addresses, routes) | `NL_` | `vpn/os/netlink.h` | os |
| nftables batch helpers | `NFT_` | `vpn/os/nft.h` | os |
| Sysctl read/write | `SYSCTL_` | `vpn/os/sysctl.h` | os |
| ServerApp (composition root, `--cleanup`) | `main()` | `main.c` | server |
| ServerSupervisor, ServerState | `SSUP_` | `server_supervisor.c` | server |
| AdminServer (command table on LineServer) | `ADMIN_` | `admin_server.c` | server |
| UserManager | `USERS_` | `user_manager.c` | server |
| AuthorizedClients, AuthorizedEntry, AuthorizedSet | `AUTHZ_` | `authorized.c` | server |
| BundleWriter | uses `BUNDLE_` | `user_manager.c` | server |
| ServerSettings | `SSET_` | `server_settings.c` | server |
| ServerNetworkSetup | `SNETSETUP_` | `server_network_setup.c` | server |
| SysctlForwarding (IForwarding) | `FWD_` | `forwarding.c` | server |
| NftNatTable (INatTable) | `NAT_` | `nat_table.c` | server |
| PrivilegeDropper | `PRIV_` | `privilege.c` | server |
| ServerNetworkThread, ServerEngine | `SENGINE_` | `server_engine.c` | server |
| Acceptor, RateLimiter, PendingConnection | `ACCEPT_` | `acceptor.c` | server |
| ServerHandshake | `SHS_` | `server_handshake.c` | server |
| Session, SessionTable (256-slot array) | `SESS_` | `session_table.c` | server |
| AddressPool, leases (256-entry arrays) | `POOL_` | `address_pool.c` | server |
| TunRouter | `ROUTER_` | `tun_router.c` | server |
| ClientReceiver | `RECV_` | `client_receiver.c` | server |
| SessionControl | `SCTL_` | `session_control.c` | server |
| ServerSender | `SSEND_` | `server_sender.c` | server |
| Sweeper | `SWEEP_` | `sweeper.c` | server |
