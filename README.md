# final-project: Linux VPN in C11

A VPN client for Linux with a custom authenticated protocol: an SSH-style host key and client key, an X25519 handshake, and ChaCha20-Poly1305 for traffic. It runs over TCP, or over UDP when that's enabled and reachable.

| Part | Binary | Status |
|---|---|---|
| Shared protocol library | `vpn_common` (static) | Designed |
| Client | `vpn-client` | Designed |
| Control tool (CLI, also the protocol a GUI uses) | `vpnctl` | Designed |
| Minimal test server | `vpn-test-server` | Designed, for testing only |
| Real server | | Not designed yet |

Start with `docs/00-overview.md`. The implementation plan is in `TODO.md`.

## Quick build

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libsodium-dev libmnl-dev libnftnl-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```
