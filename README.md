# useless-vpn, a Linux VPN in C++20

A Linux VPN with a custom authenticated protocol: an SSH-style host key and per-user client keys, a TLS 1.3 login, and AES-256-GCM for traffic. It runs over TCP, or over UDP when that's enabled and reachable. The server assigns addresses (IPv4, optional IPv6), pushes DNS, and NATs client traffic to the internet.

| Part | Binary | Status |
|---|---|---|
| Shared protocol library | `vpn_common` (static) | Implemented |
| Shared OS library | `vpn_os` (static) | Implemented |
| Client | `vpn-client` | Implemented, not yet tested as root |
| Client control tool (also the protocol a GUI uses) | `vpnctl` | Implemented |
| Server (about 100 clients, max 250) | `vpn-server` | Implemented, not yet tested as root |
| Server admin tool | `vpnserverctl` | Implemented |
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

Amazon Linux 2023, RHEL 9 and similar ship g++ 11 as `gcc-c++`, which has no `<format>`. Install a newer compiler next to it and point CMake at it in a fresh build directory:

```sh
# Amazon Linux 2023
sudo dnf install gcc14 gcc14-c++
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=gcc14-g++

# RHEL / Rocky / Alma 9
sudo dnf install gcc-toolset-13
scl enable gcc-toolset-13 -- cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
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

## Running it

There's no installer yet (the systemd install rules come with unit 19 in `SRD/TODO.md`), so set it up by hand. Both programs need root: the server sets up its tunnel, NAT and forwarding, and the client sets up tun0, routes and DNS. The simplest setup is two Linux machines, a server and a client.

The root path hasn't been tested end to end yet. If something fails, run with `-v` and keep the log.

### 1. Build and install (both machines)

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j
sudo cmake --install build-release        # vpn-server, vpnserverctl, vpn-client, vpnctl → /usr/local/bin
```

### 2. Server

```sh
sudo useradd --system --no-create-home vpnserver           # the config's process.user must exist
sudo mkdir -p /etc/vpnserver/clients/bundles /var/lib/vpnserver
sudo vpnctl keygen /etc/vpnserver/host_key                 # the server's host key, root 0600
sudo touch /etc/vpnserver/clients/authorized_clients
sudo chown -R vpnserver: /etc/vpnserver/clients
sudo chmod 700 /etc/vpnserver/clients/bundles
sudo chmod 600 /etc/vpnserver/clients/authorized_clients
sudo cp config/server.conf.example /etc/vpnserver/server.conf
sudoedit /etc/vpnserver/server.conf                        # set public_address to this machine's IPv4
sudo vpn-server -c /etc/vpnserver/server.conf -v           # stays in the foreground
```

In a second terminal, create a user:

```sh
sudo vpnserverctl create_user alice    # prints bundle=/etc/vpnserver/clients/bundles/alice.bundle
```

Open the TCP port (443) and the UDP port (52550) in the server's firewall.

### 3. Client

Copy `alice.bundle` to the client over a secure channel (for example scp), then delete it on the server. On the client:

```sh
sudo vpnctl import alice.bundle          # writes client_key, client.conf and known_hosts to /etc/vpnclient
sudo mkdir -p /var/lib/vpnclient
sudo vpn-client -c /etc/vpnclient/client.conf -v
```

### 4. Control the client

In a second terminal on the client:

```sh
sudo vpnctl status
sudo vpnctl watch                        # live events until Ctrl+C
sudo vpnctl set tunnel.udp_enabled false
sudo vpnctl disconnect                   # or Ctrl+C in the vpn-client terminal
```

On the server, `sudo vpnserverctl status` and `sudo vpnserverctl sessions` show who is connected.

### Notes

- **One machine:** put the client in its own network namespace. Otherwise its routes capture the traffic it sends to the server. See `SRD/docs/08-testing.md`.
- **No root:** a Debug build has `vpn-server --no-root --no-tun`, a test mode that only answers pings (`SRD/docs/07-test-server.md`). The client has no such mode, so a real tunnel needs root on both sides.

## Docker (server)

The `Dockerfile` builds a server-only image in an Ubuntu 24.04 image (g++ 13), so the host's own compiler doesn't matter. Build it on the server:

```sh
docker build -t useless-vpn .                       # add --build-arg JOBS=1 on a 1 GB machine
```

Run it:

```sh
docker run -d --name vpn-server --restart unless-stopped \
	--cap-add NET_ADMIN --device /dev/net/tun \
	--security-opt systempaths=unconfined \
	-p 443:443/tcp -p 52550:52550/udp \
	-e VPN_PUBLIC_ADDRESS=203.0.113.10 \
	-v vpnserver-etc:/etc/vpnserver -v vpnserver-state:/var/lib/vpnserver \
	useless-vpn -v
```

- `VPN_PUBLIC_ADDRESS` is the host's public IPv4. On the first start the container writes `/etc/vpnserver/server.conf` with it, and creates the host key and the client files. Edit the config in the `vpnserver-etc` volume later if you need other settings.
- `NET_ADMIN` and `/dev/net/tun` let the server create its tunnel and nftables rules in the container's network namespace.
- `systempaths=unconfined` makes `/proc/sys` writable. The server sets `net.ipv4.ip_forward` itself, and Docker mounts `/proc/sys` read-only by default. The setting only affects the container's own network namespace.
- The host kernel must have `nf_tables` and `tun` available (`sudo modprobe nf_tables tun`). A container can't load kernel modules.

Manage users from the host:

```sh
docker exec vpn-server vpnserverctl create_user alice
docker cp vpn-server:/etc/vpnserver/clients/bundles/alice.bundle .
docker exec vpn-server rm /etc/vpnserver/clients/bundles/alice.bundle
docker logs -f vpn-server
```

The image is for the server only: it holds `vpn-server` and `vpnserverctl`. Run the client and `vpnctl` on the client machine, as in "3. Client" above.
