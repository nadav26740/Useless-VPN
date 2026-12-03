# final-project: useless-vpn, a Linux VPN in C++20

A Linux VPN with a custom authenticated protocol: an SSH-style host key and per-user client keys, a TLS 1.3 login, and AES-256-GCM for traffic. It runs over TCP, or over UDP when that's enabled and reachable. The server assigns addresses (IPv4, optional IPv6), pushes DNS, and NATs client traffic to the internet.

| Part | Binary | Status |
|---|---|---|
| Shared protocol library | `vpn_common` (static) | Being rewritten in C++20 |
| Shared OS library | `vpn_os` (static) | Designed |
| Client | `vpn-client` | Designed |
| Client control tool (also the protocol a GUI uses) | `vpnctl` | Designed |
| Server (about 100 clients, max 250) | `vpn-server` | Designed |
| Server admin tool | `vpnserverctl` | Designed |
| GUI | | Deferred |

Start with `SRD/docs/00-overview.md`. The implementation plan is in `SRD/TODO.md`.

## Installation prerequisites

| Requirement | Minimum | Debian / Ubuntu | Fedora |
|---|---|---|---|
| C++ compiler, make | g++ 13 or clang 17 | `build-essential` | `gcc-c++ make` |
| CMake | 3.20 | `cmake` | `cmake` |
| pkg-config | | `pkg-config` | `pkgconf` |
| libuv | 1.44 | `libuv1-dev` | `libuv-devel` |
| OpenSSL | 3.0 | `libssl-dev` | `openssl-devel` |
| libmnl | 1.0.4 | `libmnl-dev` | `libmnl-devel` |
| libnftables | 1.0 | `libnftables-dev` | `nftables-devel` |

Debian / Ubuntu:

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libssl-dev libmnl-dev libnftables-dev
```

Fedora:

```sh
sudo dnf install gcc-c++ make cmake pkgconf libuv-devel openssl-devel libmnl-devel nftables-devel
```

Install the `-dev` / `-devel` packages, not just the runtime libraries. Many systems already ship `libssl.so`, `libmnl.so` and `libnftables.so`, but the build also needs the headers and the `.pc` files. Check that pkg-config finds all four:

```sh
for p in libuv openssl libmnl libnftables; do echo -n "$p: "; pkg-config --modversion $p; done
```

If one of them is missing, `cmake` stops at configure time with `Package '<name>' not found`.

## Quick build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Quick start (after building)

```sh
# server (root)
vpnctl keygen /etc/vpnserver/host_key
vpn-server -c /etc/vpnserver/server.conf &
vpnserverctl create_user alice           # writes /etc/vpnserver/clients/bundles/alice.bundle
# copy the bundle to the client machine securely, then delete it on the server

# client (root)
vpnctl import alice.bundle
vpn-client -c /etc/vpnclient/client.conf
```
