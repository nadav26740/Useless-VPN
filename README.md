# useless-vpn, a Linux VPN in C++20

A Linux VPN with its own authenticated protocol: an SSH-style host key and per-user client keys, a TLS 1.3 login, and AES-256-GCM for traffic. It runs over TCP, or over UDP when that's enabled and reachable. The server assigns addresses (IPv4, optional IPv6), pushes DNS, and NATs client traffic to the internet.

- **Simple user setup.** `vpnserverctl create_user alice` makes one bundle file; `vpnctl import` turns it into a working client.
- **Both ends authenticated.** The client pins the server's host key; the server accepts only keys listed in `authorized_clients`.
- **No leaks by default.** IPv6 goes through the tunnel or is blocked, and an optional kill switch blocks everything else, also while reconnecting.
- **Clean hosts.** Both programs record every network change before making it, and undo it on exit or after a crash.
- **Scriptable.** Both programs have a line-based control socket and a command-line tool.

| Part | Binary | Status |
|---|---|---|
| Shared protocol library | `vpn_common` (static) | Implemented |
| Shared OS library | `vpn_os` (static) | Implemented |
| Client | `vpn-client` | Implemented, not yet tested as root |
| Client control tool (also the protocol a GUI uses) | `vpnctl` | Implemented |
| Server (about 100 clients, max 250) | `vpn-server` | Implemented, not yet tested as root |
| Server admin tool | `vpnserverctl` | Implemented |
| GUI | | Deferred |

> **Status:** the root path hasn't been tested end to end yet (stage 5 in [`SRD/TODO.md`](SRD/TODO.md)). If something fails, run with `-v` and keep the log.

## Documentation

| Guide | |
|---|---|
| [Install](docs/install.md) | prerequisites, build, tests, install |
| [Server guide](docs/server.md) | set up `vpn-server`, `server.conf`, users, `vpnserverctl` |
| [Client guide](docs/client.md) | import a bundle, connect, `vpnctl`, settings, kill switch |
| [Try it on one machine](docs/try-locally.md) | server and client on one host, with a network namespace |
| [Troubleshooting](docs/troubleshooting.md) | when something fails, and cleaning up after a crash |
| [Security](SECURITY.md) | what is protected, what isn't, how to report a problem |

The design, the protocol and the plan are in [`SRD/`](SRD/docs/00-overview.md).

## Quick start

Linux only. You need g++ 13 or clang 17, CMake 3.20, and the development packages of libuv, OpenSSL 3, libmnl and libnftables. On Debian / Ubuntu:

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libssl-dev libmnl-dev libnftables-dev
```

Build and install (both machines):

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j
sudo cmake --install build-release        # vpn-server, vpnserverctl, vpn-client, vpnctl → /usr/local/bin
```

On the **server**:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vpnserver
sudo mkdir -p /etc/vpnserver/clients/bundles /var/lib/vpnserver
sudo vpnctl keygen /etc/vpnserver/host_key
sudo touch /etc/vpnserver/clients/authorized_clients
sudo chown -R vpnserver: /etc/vpnserver/clients
sudo chmod 700 /etc/vpnserver/clients /etc/vpnserver/clients/bundles
sudo chmod 600 /etc/vpnserver/clients/authorized_clients
sudo cp config/server.conf.example /etc/vpnserver/server.conf
sudoedit /etc/vpnserver/server.conf        # set public_address to this machine's IPv4
sudo vpn-server -v                         # stays in the foreground

# in a second terminal
sudo vpnserverctl create_user alice        # prints bundle=/etc/vpnserver/clients/bundles/alice.bundle
```

Open TCP 443 and UDP 52550 in the server's firewall. Copy `alice.bundle` to the client over a secure channel (for example scp), then delete it on the server.

On the **client**:

```sh
sudo mkdir -p /etc/vpnclient /var/lib/vpnclient
sudo vpnctl import alice.bundle
sudo vpn-client -v                         # stays in the foreground

# in a second terminal
sudo vpnctl status
sudo vpnctl disconnect                     # or Ctrl+C in the vpn-client terminal
```

The [server guide](docs/server.md) and the [client guide](docs/client.md) explain each step, the systemd units and the other commands.

## Development

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug     # ASan and UBSan on
cmake --build build -j
ctest --test-dir build --output-on-failure
cmake --build build --target tidy
```

| Folder | Holds |
|---|---|
| `common/` | `vpn_common`: protocol, crypto, TLS, codecs |
| `loop/` | `vpn_loop`: libuv wrappers, thread bridge, line server |
| `os/` | `vpn_os`: TUN, netlink, nftables, sysctl, state file |
| `client/`, `server/` | the two programs |
| `cli/` | `vpnctl` and `vpnserverctl` |
| `config/` | example configs and systemd units |
| `tests/` | unit tests, fuzz targets and ProVerif models |
| `docs/` | user guides |
| `SRD/` | requirements, design, protocol and the plan |

Coding rules are in [`SRD/docs/06-build-and-conventions.md`](SRD/docs/06-build-and-conventions.md). The old C11 version is on `main` up to commit `3e1ec55`.
