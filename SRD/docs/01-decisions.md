# 01 Decisions

Decisions agreed with the project owner. Changing one needs the owner's approval, and the doc that depends on it has to be updated at the same time.

## Protocol and security

| # | Topic | Decision |
|---|---|---|
| P1 | Server trust | SSH-style TOFU: show the fingerprint on the first connect, save it to known_hosts, and hard-fail with no override if the key changes |
| P2 | Handshake | TLS 1.3 (OpenSSL) over TCP. Each side presents a self-signed Ed25519 certificate made from its seed file |
| P3 | Client authentication | Client key pair preconfigured, like an SSH key, and proven by TLS. The server checks authorized_clients after the handshake |
| P4 | Clock | No clock check. TLS already stops replays |
| P5 | UDP packet header | flags 1 B, key_id 1 B, counter 8 B = 10 B, with a 4 B session_id in front. The header is AEAD associated data. key_id alone selects the key |
| P6 | Flags byte | bit0 = 1 tunnel data, 0 control. Bits 1–7 are reserved and must be 0 |
| P7 | Replay | UDP only: 64-bit counter per key and direction, plus a 2048-packet sliding window, updated only after the AEAD check succeeds. TCP relies on TLS, so a delayed control message can't be rejected |
| P8 | Control messages | Version 2 has 12 types: HEARTBEAT, PONG, TUN_CONFIG, REKEY, REKEY_ACK, UDP_REGISTER, UDP_REGISTER_ACK, UDP_PROBE, UDP_PROBE_PONG, FALLBACK_NOTICE, ERROR, CLOSE. Version 3 has HELLO and WELCOME instead of TUN_CONFIG (P18) |
| P9 | Rekey | Client starts it on its own interval (default 300 s) or near the counter limit. TCP uses a TLS key update. UDP uses fresh X25519 keys sent over TLS, with a 10 s grace window. The server switches its send key only after the first client packet under the new key |
| P10 | tun0 address | Assigned by the server in TUN_CONFIG (version 3: WELCOME) after client authentication, together with the session_id. IPv4 always, IPv6 optional |
| P11 | Settings changes | Only `tunnel.udp_enabled` affects the server. Turning it on is confirmed by UDP_REGISTER_ACK plus a probe. Every other setting is client-local. The MTU is pushed by the server in TUN_CONFIG, and liveness timings are fixed (review R1) |
| P12 | Switching to UDP | UDP_REGISTER → ACK, probe, then switch. On failure, fall back to TCP, log it and notify the server |
| P13 | Bad UDP packets | `udp_silent_drop` is on by default: invalid UDP packets are dropped without counting as failures |
| P14 | ERROR message | An ERROR with a non-zero request_id refuses only that request, and the session continues. An ERROR with request_id 0 is fatal and is followed by CLOSE |
| P15 | Timings | As in `02-protocol.md` §10: 10 s connect, handshake and TUN_CONFIG timeouts. Passive liveness: 10 s quiet → HEARTBEAT/UDP_PROBE, 30 s → lost or fallback. Server idle 40 s. 300 s default rekey with 10 s grace. Backoff 1 s to 60 s |
| P16 | Labels | Prefix `useless-vpn-v2`, see `02` §4.5. ALPN carries the protocol version (P17) |
| P17 | Protocol versions | The client offers ALPN `useless-vpn/3` and `useless-vpn/2`, the server picks the newest both know. Version 2 stays as v0.5.0 speaks it, so old and new programs work together in both directions. Dropping it needs the owner's approval (owner, 2026-12-22) |
| P18 | Session start | Version 3 opens with HELLO and WELCOME inside TLS: software version, features, UDP ciphers, rekey methods, limits, and the tunnel settings that TUN_CONFIG had. They are lists of numbered fields. Unknown fields are ignored unless marked critical. The client offers, the server chooses. The software version is only shown, never acted on. Reserved random values keep "ignore what you don't know" tested (`02` §4.6; owner, 2026-12-22) |
| P19 | Frozen formats | The TCP frame, UDP datagram and packet layouts, the control header, ERROR, CLOSE and the field format never change. Everything else is negotiated (`02` §4.7; owner, 2026-12-22) |
| P20 | Post-quantum key exchange | `post_quantum = optional`, `required` or `off` on each side, default `optional`: TLS uses X25519MLKEM768 when both sides have it, else X25519. `required` refuses a peer without it. No retry with weaker settings. OpenSSL 3.0 stays the minimum, ML-KEM needs 3.5 at run time. This replaces the earlier plan of requiring it with no fallback. The UDP rekey stays X25519 for now: its new keys also depend on the old ones, which come from the TLS secret. Post-quantum host and client keys come later, with their own design (`02` §4.1; owner, 2026-12-22) |

## Client behaviour

| # | Topic | Decision |
|---|---|---|
| C1 | Connection drop | Reconnect with backoff from 1 s doubling to a 60 s maximum, each delay a random 50–100% of that. Never exit for connection problems, including a busy server or a login that was cut off |
| C2 | Fatal errors | Host key changed, fingerprint rejected, AUTH_FAILED, network setup failure, TUN error, SIGINT/SIGTERM, CLI disconnect: terminate |
| C11 | Invalid setting | A `set` that fails local validation (unknown key, not runtime-mutable, out of range) is rejected with `ERR invalid <reason>`. Nothing changes and the tunnel keeps running |
| C3 | Kill switch | Setting `kill_switch`. When on, nftables lets traffic out only to the server and through tun0, and it stays in place during reconnect |
| C4 | IPv6 | The server can assign an IPv6 address in TUN_CONFIG. If it does, IPv6 goes through tun0 (`::/1`, `8000::/1`). If not, IPv6 is blocked with unreachable routes so it never leaks |
| C5 | Crash recovery | A state file records every network change, and startup undoes the changes left by a crashed run |
| C6 | Privileges | Requires root or CAP_NET_ADMIN, checked at startup |
| C7 | Settings source | Unix control socket with a text-line protocol, used by `vpnctl` and by the GUI. Root-only (0600) by default; `paths.control_socket_group` opens it (0660) to one group, for the GUI (owner, 2026-12-17) |
| C8 | Fingerprint confirmation | Prompt on the TTY if there is one, otherwise through the control socket (`fingerprint accept|reject`) |
| C9 | Full send queue | Drop data frames, never control frames |
| C10 | Buffers | Preallocated pool, no `malloc` per packet, no lock (one network thread). Encryption and decryption happen in place |
| C12 | Batching | Up to 64 packets per TUN read burst, one `uv_write` per batch on TCP, `recvmmsg`/`sendmmsg` on UDP, with UDP GSO and GRO when the kernel has them (C15, S19; changed 2026-12-14, it was "no GSO") |
| C14 | TUN offloads | tun0 is opened with `IFF_VNET_HDR` and TCP and UDP offloads when `tunnel.tun_offload = true` (default), the same way as the server's `vpns0` (S18) and with the same code (`vpn/os/tun_io.hpp`): reads of up to 64 KB are cut into segments before sealing, and the server's consecutive TCP segments or UDP datagrams are joined into one tun0 write. No protocol change: each side has them or not on its own. A kernel that refuses them gets a plain tun0 and a warning. Changing the setting needs a restart, since tun0 is reopened |
| C15 | UDP socket offloads | With `tunnel.udp_offload = true` (default) the UDP socket sends with `UDP_SEGMENT` (GSO) and receives with `UDP_GRO`, with the same code as the server (`vpn/os/udp_io.hpp`). A run of datagrams of the same size (the last may be shorter) goes to the kernel as one message, and the kernel hands back runs of datagrams the same way. On the wire every datagram is what it was, so no protocol change, and each side has it or not on its own. Without kernel support (`UDP_GRO` needs Linux 5.0) datagrams go one by one. If the kernel refuses a GSO message, its datagrams go one by one and GSO stops for good. Restart to change |
| C16 | vpnctl output | Text by default. `--format=json` prints every answer, event and error as one flat JSON object per line on stdout, with exit codes unchanged, and `vpnctl get` without a key reads every setting. No format version: fields are only added, never renamed or removed without the owner's approval here and in the GUI repo (`04` §5; owner, 2026-12-18, GUI change CC7) |
| C17 | Start without a password | `cmake --install` installs the polkit rule `config/50-useless-vpn.rules` to `/usr/share/polkit-1/rules.d`. It lets members of the group `vpnusers` run exactly `pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf`, with or without `-v`, without a password (action `org.freedesktop.policykit.exec`, `program` and `command_line` checked). The group is created by the admin, not the install (threat model R13; owner, 2026-12-18, GUI change CC2) |
| C18 | Spaced acknowledgements | In UDP mode TCP acknowledgements without data leave the client 2 at a time, 0.4 ms apart, for all connections together (`AckSpacer`, `03` §3). Some Wi-Fi links stop for about 0.1 s when a dozen or more small packets go up at once, which made downloads collapse (`12` §3). `tunnel.ack_spacing`: `auto` (default) turns it on only when the way to the server is Wi-Fi, so wired links keep their full speed, and `on` or `off` force it. When it can't be known, `auto` means off. When more wait than may leave, a newer acknowledgement replaces an older one of its connection, so the download itself has no speed limit (owner, 2026-12-26, unit 34) |
| C13 | Known-hosts check | Done on the network thread during the TLS handshake, before the client reveals its own key. For an unknown server the client disconnects, main prompts, then it reconnects |

## Implementation

| # | Topic | Decision |
|---|---|---|
| I1 | Language | C++20 |
| I2 | Memory and objects | Classes and abstract interfaces. `std::unique_ptr` and containers own all dynamic memory |
| I3 | Networking | libuv |
| I4 | Client threads | 2 threads: main (user input, signals, control socket, system events) and network (one libuv loop) |
| I5 | Crypto | OpenSSL: TLS 1.3, AES-256-GCM, X25519, X25519MLKEM768 (P20), Ed25519, SHA-256, HKDF |
| I6 | OS networking | Routes via netlink (libmnl), DNS via /etc/resolv.conf, firewall rules as text via libnftables |
| I7 | Config | INI `key = value`, saved atomically. Saving keeps comments, blank lines and order |
| I8 | Build | CMake ≥ 3.20, dependencies found through pkg-config |
| I9 | Scope | Client, server, shared `common`, `loop` and `os` libraries, `vpnctl`, `vpnserverctl`. The GUI has its own repo ([Useless-VPN-GUI](https://github.com/nadav26740/Useless-VPN-GUI)) |
| I10 | Diagrams | Mermaid: class diagrams and a state diagram |
| I11 | Control socket format | Text lines |
| I12 | Full-tunnel routing | Two /1 routes (`0.0.0.0/1`, `128.0.0.0/1`) via tun0. The original default route is never touched |
| I13 | File locations | Config and keys in `/etc/vpnclient`, socket `/run/vpnclient/control.sock`, state in `/var/lib/vpnclient` |
| I14 | Coding style | The style of the owner's networking libs (`06-build-and-conventions.md` §4) |

## Server

| # | Topic | Decision |
|---|---|---|
| S1 | Scale | Designed for 100 concurrent clients, hard maximum `max_clients` = 250 |
| S2 | Threads | Main plus several network workers (`server.workers`). A session belongs to one worker (`09` §1) |
| S3 | Internet egress | NAT managed by the server: it enables forwarding and installs its own nftables table `useless_vpn_nat` (masquerade + forward rules), removed on exit |
| S4 | Client-to-client | Blocked by default. `allow_client_to_client = true` lets the server forward between sessions internally |
| S5 | IPv4 assignment | Fixed /24 subnet (default 10.8.0.0/24, server .1, max 253 clients), optional per-user pin `ip=` in authorized_clients, and a reconnecting key gets its leased IP back. Sessions and addresses are 256-slot arrays indexed by host number (review R6) |
| S6 | IPv6 | Optional (`ipv6_enabled`): ULA `subnet6` (default fd00:8::/64) with NAT66 masquerade. A client's IPv6 host part is its IPv4 host number |
| S7 | Same key reconnects | The new session replaces the old one (CLOSE NORMAL to the old) and takes over its IP |
| S8 | Idle and lease | A session is ended after 40 s without a valid packet. Its IP stays leased to the key for 5 min |
| S9 | Administration | Admin Unix socket (text lines) + `vpnserverctl`: status, sessions, kick, reload, create_user, delete_user, list_users, shutdown |
| S10 | Abuse limits | `max_clients`, at most 16 handshakes in progress, 5 new handshakes per source IP per 10 s, 10 s per handshake. Over a limit, the server closes the connection before TLS |
| S11 | Privileges | Start as root for setup, then drop to user `vpnserver` keeping only CAP_NET_ADMIN + CAP_NET_BIND_SERVICE |
| S12 | Test server | No separate test server. `vpn-server` Debug builds have the test flags (`07-test-server.md`) |
| S13 | DNS | The server pushes up to 3 DNS servers in TUN_CONFIG. A client's own `dns_servers` setting overrides them |
| S14 | Users | `create_user <name>` generates the key pair on the server and writes a client bundle (key + known_hosts line + client.conf), imported with `vpnctl import`. `delete_user` revokes. `list_users` shows them all |
| S15 | Anti-spoofing | Data from a client must have that session's assigned source IP, otherwise it's dropped |
| S16 | Revocation | Removing a user or kicking sends `ERROR REVOKED` (code 0x000C) + CLOSE |
| S17 | Shared code | `vpn_os` holds the TUN, netlink, nftables, sysctl and state-file helpers. `vpn_loop` holds the Bridge and the LineServer. Both programs use them |
| S18 | TUN offloads | `vpns0` is opened with `IFF_VNET_HDR` and TCP and UDP offloads (`TUN_F_CSUM`, `TSO4`, `TSO6`, `TSO_ECN`, `USO4`, `USO6`) when `tun_offload = true` (default). A read can be a TCP or UDP super-packet of up to 64 KB, which the worker cuts into MTU-sized packets before sealing. Consecutive TCP segments, or UDP datagrams of one size, of one flow from clients are joined into one write. On the wire nothing changes, so no protocol change, and the client has them or not on its own (C14). A kernel that refuses the offloads gets plain queues, and one without the UDP offloads (before Linux 6.2) only the TCP ones (warning in the log) |
| S19 | UDP socket offloads | With `udp_offload = true` (default) every worker's UDP socket has `UDP_GRO`, and `ServerSender` joins each client's datagrams of a burst into `UDP_SEGMENT` messages (C15). A GRO read of many datagrams sends on what they made every 64 datagrams, as a read without GRO would. No protocol change. A kernel without them gets the old path and a warning in the log |
| S20 | Server image | Built on Ubuntu 26.04 (OpenSSL 3.5). The final image is `FROM scratch` with `vpn-server`, `vpnserverctl`, the libraries they load and a static busybox for the entrypoint. No package manager, so security fixes arrive by rebuilding the image. Alpine was rejected: its C library (musl) would need a second build and its own tests (owner, 2026-12-22, unit 46). Releases have it for amd64 and arm64 under one tag, each built and tested on its own CPU (owner, 2026-12-22, unit 47) |
| S21 | UDP pacing | Each client gets packets over UDP at no more than `limits.udp_rate_mbit` (default 1000, `0` = off), spread over time by `UdpPacer` in the worker. It was built to stop the collapse of downloads on a home Wi-Fi link, but didn't on its own: the cause was the client's acknowledgements (C18, `12` §3). Whether it helps together with C18 has to be measured, and if it doesn't it goes away again (owner, 2026-12-26, unit 34) |

## Deferred

| Item | Status |
|---|---|
| GUI | In its own repo. It runs the client through `pkexec` (C17) and uses `vpnctl --format=json` (C16) |
| Hybrid UDP rekey, post-quantum host and client keys | Units 22 and 23, later (P20) |

## Review of 2026-11-30 (simplifications and optimizations)

| # | Change |
|---|---|
| R1 | Settings negotiation removed (SETTINGS_CHANGE/ACK/NACK). The server pushes the MTU, and only UDP needs the server. Server rekey switch waits for the first new-key packet (fixes a UDP race) |
| R2 | ClientHello nonce cache removed. The 10 s skew check stays |
| R3 | Per-packet UTC timestamp removed (header 18 → 10 B). key_id selects the key |
| R4 | Passive liveness instead of fixed heartbeats |
| R5 | `udp_silent_drop` setting kept (owner's choice) |
| R6 | Server subnet fixed at /24, with array-based session and address tables |
| R7 | Bridge, LineServer and StateFile shared between client and server |
| R8 | Batched I/O, in-place crypto, known-hosts check on the network thread |
| R9 | Fixes: no lock on BufferPool, plain counter, a warning for `listen = 0.0.0.0` on hosts with several IPv4 addresses |


## Review of 2026-12-03 (C++20 rewrite)

The owner chose C++20, our own data path, TLS 1.3, OpenSSL AES-GCM, libuv, `sendmmsg` without GSO (GSO and GRO were added later, C15 and S19), several server threads, libnftables, and our own tests and command-line parsing. The rows above include these changes. The owner also approved three fixes:

| # | Fix |
|---|---|
| F1 | Only UDP uses the packet counter and replay window (P7) |
| F2 | A busy server makes the client retry after a random delay, not exit (C1) |
| F3 | TCP data is dropped once a client has 256 KiB queued (was 1 MiB) |
