# 10 Server config, users and admin socket

## 1. `server.conf`

Default path: `/etc/vpnserver/server.conf`. Override it with `vpn-server -c <path>`. An example is in `config/server.conf.example`. The INI rules are the same as for the client (`04` §1). The server only reads its config, so comments don't matter here.

```ini
; vpn-server configuration
[server]
listen = 0.0.0.0                  ; on a host with several IPv4 addresses, set the exact address clients reach
tcp_port = 443
udp_port = 52550
public_address = 203.0.113.10     ; IPv4 that clients connect to; written into user bundles
max_clients = 250
workers =                         ; network threads, 1-16. Empty = min(4, CPU cores)
post_quantum = optional           ; optional | required | off: post-quantum key exchange

[network]
subnet = 10.8.0.0/24              ; always a /24, server takes .1
mtu = 1400                        ; pushed to every client in TUN_CONFIG
ipv6_enabled = false
subnet6 = fd00:8::/64             ; server takes ::1, used only if ipv6_enabled
egress_interface =                ; empty = interface of the IPv4 default route
dns_servers = 1.1.1.1, 9.9.9.9    ; pushed to clients in TUN_CONFIG, max 3, empty = push nothing
allow_client_to_client = false
tun_offload = true                ; TCP and UDP offloads on vpns0; plain vpns0 if the kernel refuses them
udp_offload = true                ; UDP GSO and GRO on the UDP sockets, if the kernel has them (S19)

[limits]
handshakes_in_progress = 16
handshakes_per_ip = 5             ; new handshakes per source IP per 10 s
lease_minutes = 5
udp_rate_mbit = 1000              ; most Mbit/s to each client over UDP, sent evenly instead of in bursts. 0 = no limit (S21)

[logging]
level = info
file =

[paths]
host_key = /etc/vpnserver/host_key
authorized_clients = /etc/vpnserver/clients/authorized_clients
users_dir = /etc/vpnserver/clients/bundles
admin_socket = /run/vpnserver/admin.sock
state_file = /var/lib/vpnserver/state

[process]
user = vpnserver                  ; unprivileged user to run as after setup
```

Validation:
- `subnet` must be a /24.
- `subnet6` must be a /64.
- `mtu` must be 576–1500.
- `max_clients` must be 1–253.
- `workers` must be 1–16.
- `udp_rate_mbit` must be 0–100000.
- `post_quantum` must be `optional`, `required` or `off` (`02` §4.1). `required` locks out clients whose OpenSSL has no ML-KEM (before 3.5), and the server refuses to start with it when its own OpenSSL has none.
- `public_address` is required, because `create_user` needs it.
- `process.user` must exist.
- If `listen = 0.0.0.0` and the host has more than one IPv4 address, the server logs `warn`. UDP replies could leave from an address the client doesn't expect, and the client would then fall back to TCP.

The config is reloaded only by restarting the server. `reload` covers authorized_clients only.

## 2. Files and ownership

| Path | Owner / mode | Written by |
|---|---|---|
| `/etc/vpnserver/server.conf` | root / 0644 | The admin |
| `/etc/vpnserver/host_key` | root / 0600 (read before the privilege drop) | `vpnctl keygen` (seed format, `04` §3) |
| `/etc/vpnserver/clients/` | vpnserver / 0700 | Directory owned by vpnserver, so atomic temp-file + rename works after the privilege drop |
| `/etc/vpnserver/clients/authorized_clients` | vpnserver / 0600 | The admin, `create_user`, `delete_user` |
| `/etc/vpnserver/clients/bundles/` | vpnserver / 0700 | `create_user` |
| `/run/vpnserver/admin.sock` | vpnserver / 0600 | Server: bound **before** the privilege drop, then `chown`ed to vpnserver |
| `/var/lib/vpnserver/state` | root / 0600 | Server, before the privilege drop. After the drop it can only remove entries |

The state file is written while the server is still root, and after the drop only entries are removed from it. To make that work, the server opens the file before dropping privileges and keeps the fd open. It rewrites the file through that fd (`ftruncate` + `pwrite` + `fsync`).

## 3. `authorized_clients`

One user per line. Blank lines and `#` comments are allowed and kept on save:

```
# name is required and unique; ip= pins a tunnel IPv4 inside the subnet
ed25519 q83vE...base64...= name=alice
ed25519 Xk2pL...base64...= name=bob ip=10.8.0.20
```

- **Names:** `[a-z0-9_-]{1,32}`, unique.
- **Keys:** unique.
- **Pinned IPs:** inside `subnet`, not the server address, and unique.

Any violation makes the file invalid: at startup the server exits 1, and on `reload` it keeps the old list.

## 4. Users

| Command | Effect |
|---|---|
| `create_user <name>` | 1. Validate the name and check it's unused<br>2. Generate an Ed25519 seed with `crypto::random_bytes` and derive the public key<br>3. Write `bundles/<name>.bundle` (0600, §5) atomically<br>4. Append `ed25519 <pub> name=<name>` to authorized_clients atomically<br>5. Zeroize the seed<br>6. Send SET_AUTHORIZED<br>7. Reply `OK bundle=<path> fingerprint=SHA256:<b64>` and log `warn "copy the bundle to the client securely, then delete it"` |
| `delete_user <name>` | Remove the line atomically, delete `bundles/<name>.bundle` if it exists, send SET_AUTHORIZED (the live session gets REVOKED), reply `OK` |
| `list_users` | One row per authorized_clients line, plus its live session if online |

If writing the bundle succeeds but saving authorized_clients fails, the bundle is deleted again and the command replies `ERR io <reason>`.

## 5. User bundle format

This is a text file. `vpnctl import` (`04` §5) consumes it.

```
-----BEGIN USELESS-VPN BUNDLE v1-----
name: alice
created: 2026-11-30T16:52:00Z
-----BEGIN CLIENT_KEY-----
<base64 32-byte Ed25519 seed>
-----END CLIENT_KEY-----
-----BEGIN KNOWN_HOSTS-----
<public_address> ed25519 <base64 server host public key>
-----END KNOWN_HOSTS-----
-----BEGIN CLIENT_CONF-----
[server]
ip = <public_address>
tcp_port = <tcp_port>
udp_port = <udp_port>
[tunnel]
udp_enabled = true
dns_servers =
kill_switch = false
udp_silent_drop = true
rekey_interval_s = 300
[logging]
level = info
file =
[paths]
client_key = /etc/vpnclient/client_key
known_hosts = /etc/vpnclient/known_hosts
control_socket = /run/vpnclient/control.sock
state_file = /var/lib/vpnclient/state
-----END CLIENT_CONF-----
-----END USELESS-VPN BUNDLE v1-----
```

Parsing rules:
- The markers must appear exactly in this order.
- Section bodies are taken verbatim, line by line.
- An unknown header field is an error.

The client.conf in a bundle holds only the keys shown above, the ones v0.5.0 knows. An older client refuses a config with an unknown key, so newer settings such as `tunnel.post_quantum` are left out and get their defaults.

## 6. Admin socket protocol

This uses the same framing as the client control socket (`04` §4): UTF-8 lines, at most 1024 bytes, one reply per command, in order. Commands that return lists reply `OK count=<n>` followed by exactly `n` lines that each start with `ROW `.

| Command | Reply |
|---|---|
| `status` | `OK state=RUNNING sessions=<n> max=<max_clients> pending=<n> uptime_s=<n> rx_packets=<n> tx_packets=<n> dropped=<n>` |
| `sessions` | `OK count=<n>` + `ROW name=<n> fp=SHA256:<b64> tun_ip=<ip> tun_ip6=<ip6\|none> peer=<ip:port> transport=<tcp\|udp> since=<iso> rx=<n> tx=<n> protocol=<2\|3> version=<text\|none> key_exchange=<x25519mlkem768\|x25519>`. `version` is what the client says about itself, `none` for version 2 |
| `kick <b64 pub>` | `OK` / `ERR not_found` |
| `reload` | `OK users=<n>` / `ERR invalid <line_no> <reason>` |
| `create_user <name>` | `OK bundle=<path> fingerprint=SHA256:<b64>` / `ERR invalid_name` / `ERR exists` / `ERR io <reason>` |
| `delete_user <name>` | `OK` / `ERR not_found` / `ERR io <reason>` |
| `list_users` | `OK count=<n>` + `ROW name=<n> fp=SHA256:<b64> pinned=<ip\|none> online=<yes\|no> tun_ip=<ip\|none>` |
| `shutdown` | `OK`, then the server terminates |
| `quit` | Closes this admin connection |
| anything else | `ERR bad_command` |

## 7. `vpnserverctl`

```
vpnserverctl [-s <socket_path>] status | sessions | reload | list_users | shutdown
vpnserverctl [-s <socket_path>] kick <b64 pub>
vpnserverctl [-s <socket_path>] create_user <name> | delete_user <name>
vpnserverctl --version                  # its own version, without asking the server
```

It prints the reply lines without the `OK` and `ROW ` prefixes, as a table for list commands. Exit codes are the same as vpnctl: 0 for OK, 1 for ERR, 2 when it can't connect or the usage is wrong.

## 8. `vpn-server` command line

```
vpn-server [-c <config>] [-v]           # run in the foreground
vpn-server --cleanup [-c <config>]      # root: undo a crashed run from the state file, then exit
vpn-server --version                    # prints `vpn-server <version>`, needs no root
```

In Debug builds, the test-mode flags from `07-test-server.md` are also available.
