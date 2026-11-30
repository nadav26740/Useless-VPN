# final-project: useless-vpn, a Linux VPN in C11

A Linux VPN with a custom authenticated protocol: an SSH-style host key and per-user client keys, an X25519 handshake, and ChaCha20-Poly1305 for traffic. It runs over TCP, or over UDP when that's enabled and reachable. The server assigns addresses (IPv4, optional IPv6), pushes DNS, and NATs client traffic to the internet.

| Part | Binary | Status |
|---|---|---|
| Shared protocol library | `vpn_common` (static) | Designed |
| Shared OS library | `vpn_os` (static) | Designed |
| Client | `vpn-client` | Designed |
| Client control tool (also the protocol a GUI uses) | `vpnctl` | Designed |
| Server (about 50 clients, max 250) | `vpn-server` | Designed |
| Server admin tool | `vpnserverctl` | Designed |
| GUI | | Deferred |

Start with `SRD/docs/00-overview.md`. The implementation plan is in `SRD/TODO.md`.

## Quick build

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libsodium-dev libmnl-dev libnftnl-dev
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
