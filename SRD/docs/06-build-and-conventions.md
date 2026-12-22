# 06 Build and conventions

## 1. Repository layout

```
useless-vpn/
├── CMakeLists.txt  cmake/VpnTargets.cmake   # build; sources and tests are found automatically
│                   cmake/VpnInstall.cmake   # install rules for the units, example configs and polkit rule
├── Dockerfile           # server image (11, docs/docker.md)
├── .github/             # CI, releases and the choice of CI jobs (08 §6)
├── SRD/                 # requirements and design
├── docs/                # user guides
├── config/              # example configs, systemd units and the polkit rule
├── docker/              # server image: entrypoint, collect-root.sh (its files), release-image.sh
├── common/              # vpn_common: protocol, crypto, TLS, codecs, files. No libuv
├── loop/                # vpn_loop: libuv wrappers, Bridge, LineServer
├── os/                  # vpn_os: TUN, netlink, libnftables, sysctl, privileges, StateFile
├── client/              # vpn_client_core and vpn-client (src/main.cpp)
├── server/              # vpn_server_core and vpn-server (src/main.cpp)
├── cli/                 # vpnctl/, vpnserverctl/, and common/ (compiled into both)
└── tests/
    ├── test_main.hpp  test_util.hpp     # own test harness
    ├── unit/<library>/test_<name>.cpp   # one executable each, registered as <library>.<name>
    ├── integration/     # label "integration", no root
    ├── load/            # the 100-client test, label "load", no root (08 §2c)
    ├── fuzz/            # libFuzzer targets, -DVPN_FUZZ=ON with clang++
    ├── proverif/        # ProVerif models of the login, label "proverif" when proverif is installed
    ├── install/         # check of the install rules, label "install", no root
    ├── compat/          # this version with an old release, label "compat", no root (08 §2d)
    ├── e2e/             # network-namespace tests, need root
    ├── docker/          # test of the server image, needs Docker (08 §3b)
    └── bench/           # benchmarks and profiling, -DVPN_BENCH=ON, not run by ctest (08 §5)
```

Each library has `include/vpn/...` for headers and `src/*.cpp` for code:

| Library | Headers | Namespace |
|---|---|---|
| vpn_common | `vpn/<name>.hpp` | `vpn` |
| vpn_loop | `vpn/loop/<name>.hpp` | `vpn::loop` |
| vpn_os | `vpn/os/<name>.hpp` | `vpn::os` |
| vpn_client_core | `vpn/client/<name>.hpp` | `vpn::client` |
| vpn_server_core | `vpn/server/<name>.hpp` | `vpn::server` |

## 2. Dependencies

| Library | Minimum | Debian / Ubuntu |
|---|---|---|
| OpenSSL | 3.0 (3.5 at run time for post-quantum key exchange, P20) | `libssl-dev` |
| libuv | 1.44 | `libuv1-dev` |
| libmnl | 1.0.4 | `libmnl-dev` |
| libnftables | 1.0 | `libnftables-dev` |
| Tools | g++ 13 or clang 17 | `build-essential cmake pkg-config`, plus `clang clang-tidy` for analysis and fuzzing |

Nothing else without the owner's approval.

## 3. Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug     # ASan, UBSan and server test flags
cmake --build build -j
ctest --test-dir build --output-on-failure       # -L root or -L integration selects a group
cmake --build build --target tidy                # clang-tidy, must be clean
```

`cmake --install <build>` installs, under the prefix (default `/usr/local`):

| What | Where |
|---|---|
| The four programs | `bin/` |
| `config/vpn-server.service`, `config/vpn-client.service` | `lib/systemd/system/`, or `VPN_SYSTEMD_UNIT_DIR` (relative to the prefix, or absolute). Always `lib/`, which systemd searches, never `lib64/` |
| `config/*.conf.example` | `share/doc/useless-vpn/` |
| `config/50-useless-vpn.rules` (polkit, decision C17) | `/usr/share/polkit-1/rules.d/` for the prefixes `/usr` and `/usr/local`, since polkit doesn't read `/usr/local` on every version and `/etc` is the admin's; `share/polkit-1/rules.d/` under any other prefix; or `VPN_POLKIT_RULES_DIR` (relative to the prefix, or absolute). Installed unchanged |

The units in `config/` are written for `/usr/local/bin`. The install rewrites their `ExecStart` and `ExecStopPost` paths to `<prefix>/bin` when it runs, so `--prefix` given at install time is honoured. `DESTDIR` isn't part of those paths. Nothing is installed into `/etc`, and no user or group is created.

Warnings are errors. New source and test files need no CMake change. Tests named `test_<name>_root.cpp` get the label `root` and must skip themselves without root.

## 4. C++ conventions

**Memory**
- All dynamic memory is owned by `std::unique_ptr` or a standard container. No raw `new`, `delete`, `malloc` or `free`. `std::shared_ptr` only for truly shared ownership.
- OpenSSL objects use `vpn/openssl_ptr.hpp`, file descriptors `UniqueFd`, libuv handles `HandlePtr`, timers `loop::Timer`.
- Secrets live in `SecretBytes`. Strings that held a secret go through `wipe()`. Never log keys, secrets or packet contents.
- No allocation per packet: use the `BufferPool`.

**libuv**
- A handle is used only on its loop's thread. `uv_async_send` is the only exception.
- The loop outlives its handles. Release them before the loop is destroyed.
- No exception may leave a callback: mark callbacks `noexcept`.
- A write request owns its data and never holds a raw pointer to a session, because libuv calls its callback after the session is gone.
- Stop everything that calls `uv_async_send` on a handle before that handle is closed.

**Errors**
- Functions return `vpn::Err`, which must be checked. Constructors and startup code may throw. Factories return `nullptr` or `std::optional` when failure is normal.
- Every switch over an enum handles all values, with no `default`.

**Style**
- Tabs, Allman braces, at most 100 columns. Constants on the left in comparisons (`nullptr == p`, `0 > fd`).
- `PascalCase` classes, `snake_case` functions and variables, trailing `_` for private members, `UPPER_SNAKE` constants. No macros, except in the test harness.
- Every public function has a doxygen header: what it does, `@param`, `@return` and failure cases. Comments inside functions only explain *why*.
- No mutable globals. Dependencies go in through constructors, as interfaces where tests need a fake.

## 5. Modules

The stage is where a module first appeared (`TODO.md`).

| Stage | Library | Headers |
|---|---|---|
| 0 | common | `error`, `protocol`, `bytes`, `secret`, `openssl_ptr`, `unique_fd`, `crypto`, `atomic_file` |
| 0 | loop | `uv` (EventLoop, HandlePtr, Timer) |
| 1 | common | `log`, `values`, `file_error`, `ini`, `keyfile`, `bundle`, `buffer`, `framing`, `replay`, `keys`, `packet`, `tun_config`, `control_msg`, `line_proto`, `tls_cert`, `tls_session` |
| 1 | loop | `bridge`, `line_server`, `stream` |
| 1 | os | `state_file`, `tun`, `netlink`, `sysctl`, `nft`, `privilege` |
| 2 | server | `session_registry`, `address_pool`, `rate_limiter`, `server_settings`, `authorized`, `authorized_client`, `user_manager`, `slots`, `data_session`, `tun_router`, `client_receiver`, `server_sender`, `udp_steering`, `handover`, `server_network_setup`, `forwarding`, `nat_table` |
| 2 | client | `settings`, `known_hosts`, `backoff`, `prompt`, `network_setup`, `route`, `dns`, `killswitch` |
| 3 | server | `acceptor`, `server_session`, `session_control`, `sweeper`, `worker_messages` |
| 3 | client | `net_engine`, `net_messages`, `session`, `transport`, `control_module`, `outgoing`, `incoming`, `sender` |
| 4 | server | `server_engine`, `server_supervisor`, `admin_server`, `test_options`, `echo_tun` |
| 4 | client | `supervisor`, `control_server` |
| 6 | common | `version`, `hello`, `key_exchange` |
| 7 | common, os | `offload`; `tun_io`, `udp_io` |
| 9 | common | `json` |
