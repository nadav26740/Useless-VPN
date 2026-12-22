# 00 Overview

## Goal

Route all of a Linux machine's IPv4 traffic (and IPv6 when the server assigns an IPv6 address) through an encrypted tunnel to a VPN server. The client must be modular, follow OOP and SOLID principles in C++, and be fast.

## System at a glance

```
 apps ──► kernel routing ──► tun0 ──► vpn-client ══ TCP 443 / UDP 52550 ══► vpn-server ──► vpns0 ──► NAT ──► internet
                                        ▲
                       vpnctl / GUI ────┘ (Unix socket, text lines)          vpnserverctl ──┘ (admin socket)
```

The server handles about 100 clients (max 250). It assigns addresses, pushes DNS, NATs client traffic to the internet, and is managed through `vpnserverctl` (users, sessions, kick, reload).

- **Transport:** one TCP connection with TLS 1.3 is always open. It carries the login, control messages and, in TCP mode, data. UDP is optional, for data only, and is used when it's enabled and the server confirms it and a probe succeeds.
- **Security:** a trust-on-first-use (TOFU) server host key with a known_hosts file, preconfigured client keys with an authorized_clients file on the server, TLS 1.3 for login and TCP (with post-quantum key exchange when both sides have OpenSSL 3.5), AES-256-GCM for UDP packets, a replay window, and a rekey every 300 s.
- **Addressing:** the server assigns the client's tun0 address after authentication, in `WELCOME` (protocol version 3) or `TUN_CONFIG` (version 2).
- **Versions:** the client and the server agree on the protocol version at login, so old and new programs work together (`02` §4.1, §4.7).

## Threads

| Thread | libuv loop | Owns |
|---|---|---|
| Main | main loop | Supervisor state machine, signals, the control socket (vpnctl and GUI), the fingerprint prompt, settings and config file, NetworkSetup (tun0, routes, DNS, kill switch), backoff timer |
| Network | network loop | The session (handshake, auth, keys), TCP and UDP handles, the Outgoing, Incoming, Control and Sender modules, liveness and rekey timers, the buffer pool |

They talk only through the shared `Bridge` (`vpn_loop`): mutex-protected command and event rings, with `uv_async_t` to wake the other loop. The server has several network threads, each with its own Bridge (`09` §1).

## Document map

| File | Contents |
|---|---|
| `01-decisions.md` | Every design decision with its chosen option |
| `02-protocol.md` | Wire format, crypto, handshake, control messages, constants, error codes |
| `03-client-architecture.md` | Threads, modules, ownership, bridge messages, lifecycles, error handling |
| `04-config-and-control.md` | Config file, key files, settings rules, control socket protocol, vpnctl |
| `05-os-integration.md` | tun0, routes, DNS, IPv6, kill switch, state file, privileges |
| `06-build-and-conventions.md` | Repo layout, CMake, dependencies, coding style, prefix table |
| `07-test-server.md` | Test mode of `vpn-server` (Debug-only flags) |
| `08-testing.md` | Unit, integration and end-to-end test plan |
| `09-server-architecture.md` | Server threads, sessions, address pool, data path, lifecycles |
| `10-server-config-and-admin.md` | server.conf, authorized_clients, users and bundles, admin socket, vpnserverctl |
| `11-server-os-integration.md` | vpns0, forwarding, NAT table, privilege drop, state file, systemd |
| `12-performance.md` | Measured numbers: 100 clients on one server, the data path, and how to reproduce them |
| `13-threat-model.md` | Assets, attackers, security goals and how they are checked, known limits |

## Glossary

| Term | Meaning |
|---|---|
| Frame | TCP only: one unit inside TLS, a length, a type and either a control message or an IP packet (`02` §2) |
| Encrypted packet | UDP only: 10-byte header (flags, key_id, counter) + ciphertext + 16-byte tag |
| Data | An IP packet: a frame of type 1 on TCP, an encrypted packet with flags bit0 = 1 on UDP |
| Control message | A frame of type 0 on TCP, an encrypted packet with flags bit0 = 0 on UDP (`02` §6) |
| c2s / s2c | Client-to-server and server-to-client keys |
| key_id | 1-byte key generation number, incremented by each rekey |
