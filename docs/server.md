# Server guide

This guide sets up `vpn-server` on a Linux host and shows how to manage users with `vpnserverctl`. Build and install the binaries first ([Install](install.md)).

## 1. Before you start

- The server needs a public IPv4 address that clients can reach. IPv6 for the clients is optional, but the clients always reach the server over IPv4.
- Clients connect on TCP port 443 and UDP port 52550 by default. If a web server already uses 443 on this host, pick another `tcp_port`.
- `vpn-server` must start as root. After setting up the tunnel, NAT and forwarding, it drops to an unprivileged user (`process.user`) and keeps only `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`.
- One server handles about 100 clients, and at most 250.

## 2. First-time setup

Run these once, as root:

```sh
# The unprivileged user the server drops to (process.user)
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vpnserver

# Folders
sudo mkdir -p /etc/vpnserver/clients/bundles /var/lib/vpnserver

# The server's host key: root-owned, 0600. Clients pin it.
sudo vpnctl keygen /etc/vpnserver/host_key

# The user list. The server rewrites it after the privilege drop, so vpnserver owns the folder.
sudo touch /etc/vpnserver/clients/authorized_clients
sudo chown -R vpnserver: /etc/vpnserver/clients
sudo chmod 700 /etc/vpnserver/clients /etc/vpnserver/clients/bundles
sudo chmod 600 /etc/vpnserver/clients/authorized_clients

# The config
sudo cp config/server.conf.example /etc/vpnserver/server.conf
sudoedit /etc/vpnserver/server.conf
```

In `server.conf`, set at least `public_address` to the IPv4 that clients connect to. It goes into every user bundle. Section 3 describes the other keys.

The files the server uses, and who owns them:

| Path | Owner / mode | Holds |
|---|---|---|
| `/etc/vpnserver/server.conf` | root / 0644 | the config |
| `/etc/vpnserver/host_key` | root / 0600 | the host private key (read before the privilege drop) |
| `/etc/vpnserver/clients/` | vpnserver / 0700 | the user list and bundles |
| `/etc/vpnserver/clients/authorized_clients` | vpnserver / 0600 | one line per user |
| `/etc/vpnserver/clients/bundles/` | vpnserver / 0700 | bundles made by `create_user`, waiting to be copied |
| `/run/vpnserver/admin.sock` | vpnserver / 0600 | the admin socket that `vpnserverctl` uses |
| `/var/lib/vpnserver/state` | root / 0600 | what the server changed on the host, for crash cleanup |

## 3. `server.conf`

The format is INI: `[section]` headers and `key = value` lines. Comments start with `;` or `#`. An unknown key, a duplicate key or a missing required key stops the server with exit code 1. The server reads the config only at startup, so restart it after a change.

### `[server]`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `0.0.0.0` | IPv4 address to listen on. On a host with several IPv4 addresses, set the exact address clients reach, or UDP replies may leave from the wrong one and clients fall back to TCP |
| `tcp_port` | `443` | TCP port. Every client connects here first |
| `udp_port` | `52550` | UDP port for the faster data path |
| `public_address` | required | IPv4 that clients connect to. Written into user bundles |
| `max_clients` | `250` | 1–253 |
| `workers` | empty | network threads, 1–16. Empty means min(4, CPU cores) |
| `post_quantum` | `optional` | key exchange that a future quantum computer can't break (X25519MLKEM768). It needs OpenSSL 3.5 or later on both sides. `optional`: use it with every client that has it. `required`: refuse the others. `off`: X25519 only. `vpnserverctl sessions` shows it per client as `key_exchange`. Version 0.5.0 doesn't know this key, so remove the line before going back to it |

### `[network]`

| Key | Default | Meaning |
|---|---|---|
| `subnet` | `10.8.0.0/24` | tunnel IPv4 subnet. Must be a /24. The server takes `.1` |
| `mtu` | `1400` | tunnel MTU, 576–1500, pushed to every client |
| `ipv6_enabled` | `false` | also give clients an IPv6 address and route IPv6 through the tunnel |
| `subnet6` | `fd00:8::/64` | tunnel IPv6 subnet, a /64. Used only when `ipv6_enabled` is true |
| `egress_interface` | empty | where client traffic leaves for the internet. Empty means the interface of the IPv4 default route |
| `dns_servers` | `1.1.1.1, 9.9.9.9` | up to 3 IPv4 DNS servers pushed to clients. Empty pushes none |
| `allow_client_to_client` | `false` | let clients reach each other's tunnel addresses |
| `tun_offload` | `true` | let the kernel hand `vpns0` TCP and UDP packets of up to 64 KB, and join the clients' TCP segments and UDP datagrams before writing them. Fewer system calls per byte; clients see no difference. The UDP part needs Linux 6.2 or later. If the kernel refuses, the server uses what it has, down to a plain `vpns0`, and logs a warning |
| `udp_offload` | `true` | send each client's datagrams to the kernel in batches of up to 64 KB (UDP GSO), and take them back the same way (UDP GRO). The datagrams on the wire are the same; it only saves system calls and kernel work. Without kernel support (Linux 5.0 or later) the server logs a warning and sends them one by one |

### `[limits]`

| Key | Default | Meaning |
|---|---|---|
| `handshakes_in_progress` | `16` | logins handled at the same time |
| `handshakes_per_ip` | `5` | new logins per source IP per 10 seconds |
| `lease_minutes` | `5` | how long a disconnected client keeps its tunnel address |
| `udp_rate_mbit` | `1000` | highest download speed of each client over UDP, in Mbit/s, 0–100000. The server spreads the packets evenly at this rate, because some links lose packets when they come in bursts. Set it a little below the speed of your clients' links if UDP downloads are slow ([Troubleshooting](troubleshooting.md#the-udp-tunnel-is-slow)). `0`: no limit, as before. The TCP tunnel isn't limited. Version 0.9.6 and older don't know this key, so remove the line before going back to one |

### `[logging]`, `[paths]`, `[process]`

| Key | Default | Meaning |
|---|---|---|
| `logging.level` | `info` | `error`, `warn`, `info` or `debug`. `vpn-server -v` forces `debug` |
| `logging.file` | empty | log file. Empty means stderr (the journal under systemd) |
| `paths.host_key` | `/etc/vpnserver/host_key` | |
| `paths.authorized_clients` | `/etc/vpnserver/clients/authorized_clients` | |
| `paths.users_dir` | `/etc/vpnserver/clients/bundles` | where `create_user` writes bundles |
| `paths.admin_socket` | `/run/vpnserver/admin.sock` | |
| `paths.state_file` | `/var/lib/vpnserver/state` | |
| `process.user` | `vpnserver` | the user to drop to. Must exist |

## 4. Run the server

### In the foreground

Good for the first run, because you see the log:

```sh
sudo vpn-server -c /etc/vpnserver/server.conf -v
```

`-c` defaults to `/etc/vpnserver/server.conf`. Stop it with Ctrl+C or `sudo vpnserverctl shutdown`. Either way it removes its NAT table, restores the forwarding sysctls and deletes `vpns0`.

### As a systemd service

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vpn-server
journalctl -u vpn-server -f
```

`cmake --install` put the unit in `/usr/local/lib/systemd/system` ([Install](install.md#4-install)). The unit runs `vpn-server --cleanup` after every stop, so a crash never leaves NAT rules or forwarding settings behind.

### Open the firewall

Allow the two ports in, for example with ufw:

```sh
sudo ufw allow 443/tcp
sudo ufw allow 52550/udp
```

If UDP is blocked, clients still work over TCP, only slower.

The server forwards client traffic from `vpns0` to the egress interface. If another firewall (ufw, firewalld, Docker) has a forward chain with policy drop, it may drop that traffic. The server warns about it at startup:

```
forward chain <name> has policy drop: it may drop the clients' traffic
```

Then allow forwarding from `vpns0`, for example with ufw (replace `eth0` with your egress interface):

```sh
sudo ufw route allow in on vpns0 out on eth0
```

## 5. Manage users

`vpnserverctl` talks to the running server over its admin socket, so the server must be running.

### Add a user

```sh
sudo vpnserverctl create_user alice
```

Names are 1 to 32 characters of `a-z`, `0-9`, `_` and `-`. The server makes a new key for alice, adds alice to `authorized_clients`, and prints the bundle path and the key's fingerprint:

```
bundle=/etc/vpnserver/clients/bundles/alice.bundle fingerprint=SHA256:...
```

The bundle holds alice's **private key**. Copy it to alice's machine over a secure channel, then delete it here:

```sh
sudo scp /etc/vpnserver/clients/bundles/alice.bundle alice@laptop:
sudo rm /etc/vpnserver/clients/bundles/alice.bundle
```

On that machine, alice runs `sudo vpnctl import alice.bundle` ([Client guide](client.md)).

### List users and sessions

```sh
sudo vpnserverctl list_users    # every user, pinned address, online or not
sudo vpnserverctl sessions      # connected users: tunnel IP, peer address, tcp or udp, traffic, version, key exchange
sudo vpnserverctl status        # session count, uptime, packet counters
```

### Remove a user

```sh
sudo vpnserverctl delete_user alice
```

This removes alice's line, and the bundle if it's still there. If alice is connected, the session ends at once, and the client can't log in again.

### Disconnect a user without removing them

`kick` takes the user's public key, which is the second field of their `authorized_clients` line:

```sh
pub=$(sudo awk '/name=alice( |$)/ {print $2}' /etc/vpnserver/clients/authorized_clients)
sudo vpnserverctl kick "$pub"
```

The client reconnects by itself. Use `delete_user` to keep someone out.

### Give a user a fixed tunnel address

Add `ip=` to the user's line in `authorized_clients`, then reload:

```
ed25519 Xk2pL...base64...= name=bob ip=10.8.0.20
```

```sh
sudo vpnserverctl reload
```

The address must be inside `subnet`, must not be the server's `.1` and must not be pinned to another user. If the file has an error, `reload` reports the line and keeps the old list. At startup, an invalid file stops the server.

### Add a user whose key was made on the client

A user can make their own key with `vpnctl keygen` (see [Client without a bundle](client.md#7-client-without-a-bundle)) and send you the public line it prints. Append it with a name, then reload:

```sh
echo 'ed25519 <base64 pub> name=carol' | sudo tee -a /etc/vpnserver/clients/authorized_clients
sudo vpnserverctl reload
```

Also send carol the host key's fingerprint, to compare at the first connect. If you kept the public key that `vpnctl keygen` printed when you made the host key, the fingerprint is:

```sh
echo '<base64 host pub>' | base64 -d | openssl dgst -sha256 -binary | base64 | tr -d '=' | sed 's/^/SHA256:/'
```

Otherwise compute it from the host key file:

```sh
{ printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'; sudo base64 -d /etc/vpnserver/host_key; } \
  | openssl pkey -inform DER -pubout -outform DER | tail -c 32 \
  | openssl dgst -sha256 -binary | base64 | tr -d '=' | sed 's/^/SHA256:/'
```

The first `printf` is the fixed DER header of an Ed25519 private key. The command prints the same `SHA256:...` text that the client shows.

## 6. `vpnserverctl` reference

```
vpnserverctl [-s <socket_path>] status | sessions | reload | list_users | shutdown
vpnserverctl [-s <socket_path>] kick <b64 pub>
vpnserverctl [-s <socket_path>] create_user <name> | delete_user <name>
```

| Command | Does |
|---|---|
| `status` | state, sessions, limit, logins in progress, uptime, packet counters |
| `sessions` | one row per connected client: name, key fingerprint, tunnel addresses, peer address, transport, connected since, traffic, protocol version, the client's version (`none` for 0.5.0 and older) and `key_exchange` |
| `list_users` | one row per user in `authorized_clients` |
| `create_user <name>` | makes a key and a bundle, adds the user |
| `delete_user <name>` | removes the user and ends their session |
| `kick <b64 pub>` | ends one session. The client may reconnect |
| `reload` | re-reads `authorized_clients`. Sessions of removed users end |
| `shutdown` | stops the server cleanly |
| `--version` | prints the version of vpnserverctl, also without a server. `vpn-server --version` prints the server's |

`-s` defaults to `/run/vpnserver/admin.sock`. Exit codes: 0 on success, 1 when the server refused the command, 2 when the socket can't be reached or the usage is wrong.

## 7. What the server changes on the host

| Change | Undone on |
|---|---|
| creates the TUN device `vpns0` with the `.1` address of `subnet` | stop (the kernel removes it with the process) |
| sets `net.ipv4.ip_forward=1`, and `net.ipv6.conf.all.forwarding=1` when `ipv6_enabled` is true. A value that is already right is left alone | stop: the old values come back |
| adds the nftables table `inet useless_vpn_nat`: masquerade from `subnet` out of the egress interface, and forward rules between `vpns0` and the egress interface | stop |

Each change is written to the state file before it's made. After a crash (`kill -9`, power loss), run:

```sh
sudo vpn-server --cleanup -c /etc/vpnserver/server.conf
```

It undoes whatever the state file lists and exits. A normal start does the same thing first, and logs `recovered from previous crash`.
