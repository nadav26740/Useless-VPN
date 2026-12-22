# 13 Threat model

What useless-vpn protects, against whom, and what it doesn't. The protocol is in `02-protocol.md`. The login is checked with ProVerif in `tests/proverif/`, and every parser of untrusted input has a fuzz target in `tests/fuzz/`.

## 1. Assets

| Asset | Where it lives |
|---|---|
| Tunnel traffic: IP packets between the client and the server | tun0, the TLS connection, UDP packets |
| Client key (Ed25519 seed) | Client `/etc/vpnclient/client_key` (root, 0600). Briefly in the server's `bundles/` after `create_user` |
| Server host key (Ed25519 seed) | Server `/etc/vpnserver/host_key` (root, 0600) |
| Session keys: TLS traffic keys, UDP keys, X25519 rekey secrets | Process memory only, in `SecretBytes` |
| Who the client is (its public key) | Sent only inside TLS, after the host-key check |
| The client's own network: routes, DNS, firewall | The client host |
| The server's network and the clients behind it | The server host, vpns0, NAT table |
| Availability of the server | Accept loop, handshake slots, address pool |

## 2. Attackers

| Attacker | Can | In scope |
|---|---|---|
| **A1 Passive network** | Read every packet between client and server, for as long as they like, and keep them | Yes |
| **A2 Active network** | A1, plus drop, delay, replay, reorder, change and inject packets, and run their own server | Yes |
| **A3 Rogue authorized user** | Has a valid client key of their own and connects normally | Yes |
| **A4 Unauthorized client** | Reaches the server port without a key in authorized_clients | Yes |
| **A5 Local user without root** | Runs programs on the client or server host | Yes |
| **A6 Later key theft** | Steals the long-term keys after the sessions ended | Yes, for recorded traffic |
| **A7 Root, or the kernel, on either host** | Everything | No: they own the endpoint |
| **A8 Quantum computer** | Breaks X25519 and Ed25519 | From unit 21 on: yes for traffic recorded today and decrypted later, when the session used X25519MLKEM768 (G15). No for an attack during the login (§5) |

## 3. Security goals and how they are met

| # | Goal | Mechanism | Checked by |
|---|---|---|---|
| G1 | The client talks only to the real server | Host key pinned in known_hosts (TOFU, or from the bundle). A changed key is fatal with no override (P1). TLS 1.3 CertificateVerify proves the server owns the key | ProVerif `login.pv`: ClientConnected ⇒ ServerAccepts (injective) |
| G2 | The server serves only authorized clients | TLS requires a client certificate and its CertificateVerify. The key must be in authorized_clients. The client counts as connected only after TUN_CONFIG (§4.3) | ProVerif `login.pv`: ServerAccepts(A) ⇒ ClientSentCert(A) (injective) |
| G3 | Tunnel traffic stays confidential and unmodified | TLS 1.3 on TCP. AES-256-GCM with the header as AAD on UDP. Keys from the TLS exporter, then X25519 rekeys | ProVerif secrecy of packets under key 0 and key 1. Fuzz `packet`: a changed byte never opens |
| G4 | Recorded traffic stays secret if the long-term keys are stolen later (forward secrecy) | Ephemeral (EC)DHE in TLS 1.3, fresh X25519 for each UDP rekey, no resumption or tickets | ProVerif `login_fs.pv` |
| G5 | Leaked UDP keys stop working at the next rekey | The new keys mix in a fresh X25519 secret. REKEY travels over TLS, not UDP | ProVerif `login_rekey.pv` |
| G6 | Replayed packets are dropped | UDP: counter + 2048-packet window, updated only after the AEAD check. TCP: TLS | Unit tests, fuzz `replay` against a model |
| G7 | An attacker that fails the host-key check doesn't learn who the client is | The client checks the server key inside the verify callback, before it sends its own certificate. TLS 1.3 encrypts certificates (C13) | ProVerif `login_hiding.pv`: `attacker(pk(skA))` is false |
| G8 | An attacker can't make the client give up on its own | Only a host-key mismatch, a rejected fingerprint and AUTH_FAILED are fatal (C2). AUTH_FAILED arrives inside TLS from the authenticated server | ProVerif `login.pv`: ClientAuthFailed ⇒ ServerRejected |
| G9 | A client can't pose as another client inside the tunnel | The server drops packets whose source address isn't the session's own (anti-spoofing). Client-to-client traffic is blocked by default (S4) | Unit tests, fuzz `ip_routing` |
| G10 | Revoked users are cut off at once | `delete_user` and `kick` send `ERROR REVOKED` and end the session. `reload` ends sessions whose key is gone | Unit tests |
| G11 | No traffic leaks outside the tunnel | Two /1 routes, IPv6 routed or blocked (C4), optional kill switch kept during reconnects (C3) | End-to-end tests (unit 19) |
| G12 | Malformed input can't crash or take over a program | Fixed-size parsers with length checks. Sanitizers in Debug builds. No exception leaves a libuv callback | 10 fuzz targets, ASan and UBSan |
| G13 | One client or source can't exhaust the server | `max_clients`, 16 handshakes in progress, 5 handshakes per source IP per 10 s, 10 s handshake timeout, refusal before TLS (S10). `TCP_HIGH_WATER` per session | Unit tests, the 100-client test (`tests/load`, `08` §2c) |
| G14 | Secrets don't leak through logs or freed memory | Secrets only in `SecretBytes`, wiped on destruction. Never logged. Key files 0600 | Code review |
| G15 | Traffic recorded today stays secret from a later quantum computer, when both sides have ML-KEM (unit 21) | TLS key exchange X25519MLKEM768: an attacker must break both X25519 and ML-KEM-768. The first UDP keys come from the TLS secret. Each UDP rekey runs inside TLS and mixes in the old keys, so it stays covered although it is X25519 only | Tests of every `post_quantum` pair, `key_exchange` in both `status` outputs, ProVerif `login_fs.pv` |
| G16 | An attacker can't push two new programs to version 2 or to X25519 (units 21 and 44) | ALPN and the key exchange groups are part of the signed TLS transcript, HELLO and WELCOME are inside TLS, and the client never retries with weaker settings (`02` §4.1) | Tests with changed ALPN lists and groups |

## 4. Known limits and accepted risks

| # | Limit | Why it is accepted, or what mitigates it |
|---|---|---|
| R1 | **First connect without a bundle (TOFU).** An A2 attacker present at the very first connect can show their key, and a user who accepts the fingerprint without comparing it is fooled for good | `vpnctl import` of a bundle pins the key with no TOFU step. The prompt shows the SHA256 fingerprint to compare |
| R2 | **A2 can stop the VPN.** Dropping packets cuts the connection, and showing a different host key makes the client exit (C2) | No protocol can prevent denial of service by an on-path attacker. With the kill switch on, nothing leaks while it is down |
| R3 | **The protocol is recognisable.** ALPN `useless-vpn/3` and `useless-vpn/2` are sent in the clear, and packet sizes and timing are not padded | Not a goal: this VPN protects content, not the fact that a VPN is in use |
| R4 | **UDP can be blocked or degraded** to force TCP | Only performance changes. TCP is as secure |
| R5 | **The `session_id` is not authenticated** | A changed value only causes a lookup miss or a failed decryption (`02` §3) |
| R6 | **The bundle carries the client seed.** Whoever copies it can be that user | The server logs a warning to copy it securely and then delete it. Files are 0600 in a 0700 directory |
| R7 | **A stolen server host key** lets the thief pose as the server to every client | Keep `host_key` root-only. A new key needs every client's known_hosts updated (P1 has no override) |
| R8 | **A stolen client key** lets the thief log in as that user until it is revoked | `delete_user` revokes and cuts the live session (G10) |
| R9 | **`post_quantum = optional` can end up without post-quantum protection**, when one side has an OpenSSL before 3.5 or has it `off`. Until unit 21 nothing controls or shows it at all. Such recorded traffic could be read by a future quantum computer | `status` shows the key exchange of the session. `required` on either side refuses anything weaker |
| R10 | **Core dumps and swap** could hold keys. No `PR_SET_DUMPABLE`, `mlock` or systemd sandboxing is used yet | Open item for the owner (§6) |
| R11 | **The client runs as root** (or with CAP_NET_ADMIN), with no privilege drop | It needs to change routes, DNS and nftables while running. The control socket is 0600 by default, so only root can steer it. With `paths.control_socket_group` (for the GUI) it is 0660 and every member of that group can disconnect, change settings, turn the kill switch off and accept a new server's fingerprint. That group is then the trust boundary: add only people who may control this machine's VPN. The client checks every `set` value as before, and no setting that names a file the root client writes can change through the socket: `logging.file` is restart-only (owner, 2026-12-18), like every `paths.*` key |
| R12 | **DNS without the kill switch** may use the system resolver during a reconnect | Turn on `kill_switch` |
| R13 | **Members of `vpnusers` can start the client as root** without a password, through `pkexec` and the polkit rule `50-useless-vpn.rules` (C17, for the GUI) | The rule allows only `/usr/local/bin/vpn-client -c /etc/vpnclient/client.conf`, with or without `-v`: the root-owned config, so a member can't choose another config, key or program. Every other command line falls through to the admin password. As with R11, membership of `vpnusers` is the trust boundary. Without the group the rule allows nothing |

## 5. Out of scope

- An attacker with root on the client or server (A7), or a compromised kernel or build machine.
- Side channels (timing, cache, power) beyond what OpenSSL already defends against.
- Hiding that a VPN is used, or resisting censorship (R3).
- A quantum computer used during the login (A8): it could forge the Ed25519 signatures and pose as the server or a client. Post-quantum host and client keys are unit 23, later. A leak of the current UDP keys together with a quantum computer is covered only by unit 22, also later.
- Anything the user sends to a destination after it leaves the server: the VPN protects only the path between client and server.

## 6. Open items for the owner

These are not decisions yet. Each one would change a program or a unit file, so they wait for approval:

1. Call `prctl(PR_SET_DUMPABLE, 0)` at startup in `vpn-client` and `vpn-server` so that key material can't end up in a core dump (R10).
2. Add systemd hardening to both units: `NoNewPrivileges=yes`, `ProtectSystem=strict` with `ReadWritePaths` for the config, state and runtime directories, `ProtectHome=yes`, `PrivateTmp=yes`, and a `CapabilityBoundingSet` limited to what each program needs (R10, R11).
