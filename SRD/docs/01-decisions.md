# 01 Decisions

Decisions agreed with the project owner. Changing one needs the owner's approval, and the doc that depends on it has to be updated at the same time.

## Protocol and security

| # | Topic | Decision |
|---|---|---|
| P1 | Server trust | SSH-style TOFU: show the fingerprint on the first connect, save it to known_hosts, and hard-fail with no override if the key changes |
| P2 | Handshake | X25519 ephemeral DH. The server signs the transcript hash H with Ed25519, so the signature covers both DH values, nonces, version and times |
| P3 | Client authentication | Client key pair preconfigured, like an SSH key. The client signs H, encrypted, after the handshake. The server checks authorized_clients |
| P4 | Clock | UTC Unix seconds only. Skew of more than 10 s means reject. No timezone or whole-hour allowance |
| P5 | Packet header | flags 1 B, key_id 1 B, counter 8 B = 10 B. UDP adds a 4 B session_id in front. The header is AEAD associated data. There's no per-packet timestamp: key_id alone selects the key (review R3) |
| P6 | Flags byte | bit0 = 1 tunnel data, 0 control. Bits 1–7 are reserved and must be 0 |
| P7 | Replay | 64-bit counter per key and direction, plus a 2048-packet sliding window. The window is updated only after the AEAD check succeeds |
| P8 | Control messages | 13 types: HEARTBEAT, PONG, CLIENT_AUTH, TUN_CONFIG, REKEY, REKEY_ACK, UDP_REGISTER, UDP_REGISTER_ACK, UDP_PROBE, UDP_PROBE_PONG, FALLBACK_NOTICE, ERROR, CLOSE |
| P9 | Rekey | Client starts it on its own interval (default 300 s) or near the counter limit. Fresh ephemeral DH inside the tunnel, no re-authentication. The old key is accepted for a 10 s grace window. The server switches its send key only after the first client packet under the new key (review R1) |
| P10 | tun0 address | Assigned by the server in TUN_CONFIG after client authentication, together with the session_id. IPv4 always, IPv6 optional |
| P11 | Settings changes | Only `tunnel.udp_enabled` affects the server. Turning it on is confirmed by UDP_REGISTER_ACK plus a probe. Every other setting is client-local. The MTU is pushed by the server in TUN_CONFIG, and liveness timings are fixed (review R1) |
| P12 | Switching to UDP | UDP_REGISTER → ACK, probe, then switch. On failure, fall back to TCP, log it and notify the server |
| P13 | Bad UDP packets | `udp_silent_drop` is on by default: invalid UDP packets are dropped without counting as failures |
| P14 | ERROR message | An ERROR with a non-zero request_id refuses only that request, and the session continues. An ERROR with request_id 0 is fatal and is followed by CLOSE |
| P15 | Timings | As in `02-protocol.md` §10: 10 s connect, handshake and TUN_CONFIG timeouts. Passive liveness: 10 s quiet → HEARTBEAT/UDP_PROBE, 30 s → lost or fallback. Server idle 40 s. 300 s default rekey with 10 s grace. Backoff 1 s to 60 s |
| P16 | Domain-separation labels | Prefix `useless-vpn-v1`: `"useless-vpn-v1 server hello"`, `"useless-vpn-v1 client auth"`, `"useless-vpn-v1 c2s"`, `"useless-vpn-v1 s2c"`. Bump to `-v2` on an incompatible protocol change |

## Client behaviour

| # | Topic | Decision |
|---|---|---|
| C1 | Connection drop | Reconnect with backoff from 1 s doubling to a 60 s maximum. Never exit for connection problems |
| C2 | Fatal errors | Handshake or auth failure, host key changed, fingerprint rejected, no TUN_CONFIG, network setup failure, TUN error, SIGINT/SIGTERM, CLI disconnect: terminate |
| C11 | Invalid setting | A `set` that fails local validation (unknown key, not runtime-mutable, out of range) is rejected with `ERR invalid <reason>`. Nothing changes and the tunnel keeps running |
| C3 | Kill switch | Setting `kill_switch`. When on, nftables lets traffic out only to the server and through tun0, and it stays in place during reconnect |
| C4 | IPv6 | The server can assign an IPv6 address in TUN_CONFIG. If it does, IPv6 goes through tun0 (`::/1`, `8000::/1`). If not, IPv6 is blocked with unreachable routes so it never leaks |
| C5 | Crash recovery | A state file records every network change, and startup undoes the changes left by a crashed run |
| C6 | Privileges | Requires root or CAP_NET_ADMIN, checked at startup |
| C7 | Settings source | Unix control socket with a text-line protocol, used by `vpnctl` and by a future GUI |
| C8 | Fingerprint confirmation | Prompt on the TTY if there is one, otherwise through the control socket (`fingerprint accept|reject`) |
| C9 | Full send queue | Drop data frames, never control frames |
| C10 | Buffers | Preallocated pool, no `malloc` per packet, no lock (one network thread). Encryption and decryption happen in place |
| C12 | Batching | Up to 64 packets per TUN read burst, one `uv_write` (writev) per batch on TCP, `recvmmsg`/`sendmmsg` on UDP (review R8) |
| C13 | Known-hosts check | Done on the network thread with the entry passed in CONNECT. Only unknown servers go to main for a prompt (review R8) |

## Implementation

| # | Topic | Decision |
|---|---|---|
| I1 | Language | C11 (`-std=c11 -pedantic -Wall -Wextra`) |
| I2 | OOP in C | Opaque structs plus function-pointer interfaces |
| I3 | Networking | libuv |
| I4 | Threads | 2 threads: main (user input, signals, control socket for CLI and GUI, system events) and network (Outgoing, Incoming, Control and Sender modules on one libuv loop) |
| I5 | Crypto | libsodium: X25519, Ed25519, SHA-256, HMAC-SHA256 (for HKDF), ChaCha20-Poly1305-IETF |
| I6 | OS networking | Routes via netlink (libmnl), DNS via /etc/resolv.conf, kill switch via libnftnl |
| I7 | Config | INI `key = value`, saved atomically. Saving keeps comments, blank lines and order |
| I8 | Build | CMake ≥ 3.20, dependencies found through pkg-config |
| I9 | Scope | Client, server, shared `common` and `os` libraries, `vpnctl`, `vpnserverctl`. The GUI is deferred |
| I10 | Diagrams | Mermaid: class diagrams and a state diagram |
| I11 | Control socket format | Text lines |
| I12 | Full-tunnel routing | Two /1 routes (`0.0.0.0/1`, `128.0.0.0/1`) via tun0. The original default route is never touched |
| I13 | File locations | Config and keys in `/etc/vpnclient`, socket `/run/vpnclient/control.sock`, state in `/var/lib/vpnclient` |
| I14 | Coding style | The style of the owner's networking libs (`06-build-and-conventions.md` §4) |

## Server

| # | Topic | Decision |
|---|---|---|
| S1 | Scale | Designed for about 50 concurrent clients, hard maximum `max_clients` = 250 |
| S2 | Threads | Main (admin socket, signals, config, users, OS setup) + one network thread (one libuv loop for every session, vpns0, TCP, UDP) |
| S3 | Internet egress | NAT managed by the server: it enables forwarding and installs its own nftables table `useless_vpn_nat` (masquerade + forward rules), removed on exit |
| S4 | Client-to-client | Blocked by default. `allow_client_to_client = true` lets the server forward between sessions internally |
| S5 | IPv4 assignment | Fixed /24 subnet (default 10.8.0.0/24, server .1, max 253 clients), optional per-user pin `ip=` in authorized_clients, and a reconnecting key gets its leased IP back. Sessions and addresses are 256-slot arrays indexed by host number (review R6) |
| S6 | IPv6 | Optional (`ipv6_enabled`): ULA `subnet6` (default fd00:8::/64) with NAT66 masquerade. A client's IPv6 host part is its IPv4 host number |
| S7 | Same key reconnects | The new session replaces the old one (CLOSE SHUTDOWN to the old) and takes over its IP |
| S8 | Idle and lease | A session is ended after 40 s without a valid packet. Its IP stays leased to the key for 5 min |
| S9 | Administration | Admin Unix socket (text lines) + `vpnserverctl`: status, sessions, kick, reload, create_user, delete_user, list_users, shutdown |
| S10 | Abuse limits | `max_clients`, at most 16 handshakes in progress, 5 new handshakes per source IP per 10 s, 10 s per handshake stage. There's no ClientHello nonce cache: replays can't complete because the client signs H (review R2) |
| S11 | Privileges | Start as root for setup, then drop to user `vpnserver` keeping only CAP_NET_ADMIN + CAP_NET_BIND_SERVICE |
| S12 | Test server | No separate test server. `vpn-server` Debug builds have the test flags (`07-test-server.md`) |
| S13 | DNS | The server pushes up to 3 DNS servers in TUN_CONFIG. A client's own `dns_servers` setting overrides them |
| S14 | Users | `create_user <name>` generates the key pair on the server and writes a client bundle (key + known_hosts line + client.conf), imported with `vpnctl import`. `delete_user` revokes. `list_users` shows them all |
| S15 | Anti-spoofing | Data from a client must have that session's assigned source IP, otherwise it's dropped |
| S16 | Revocation | Removing a user or kicking sends `ERROR REVOKED` (code 0x000C) + CLOSE |
| S17 | Shared code | `vpn_os` holds the TUN, netlink, nftables, sysctl and state-file helpers. `vpn_common` holds the generic thread Bridge and the text-line socket server (LineServer). Both programs use them (review R7) |

## Deferred

| Item | Status |
|---|---|
| GUI | Deferred. It will use the client control socket protocol (`04` §4) |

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

