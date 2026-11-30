# 09 Server architecture (`vpn-server`)

Diagrams: `SRD/server/server-flow-full.mermaid`, `SRD/server/server-flow-summary.mermaid`, `SRD/server/uml/1-main.mermaid`, `2-runtime.mermaid` and `3-state.mermaid`. The server implements the server side of `02-protocol.md` and reuses `vpn_common` (codecs, crypto, framing, INI, key files) and `vpn_os` (TUN, netlink, nftables, sysctl and state-file helpers). The thread Bridge and the admin LineServer are the same shared modules the client uses.

**Scale target:** about 50 concurrent clients, with a hard maximum of `max_clients` (default 250, at most 253 because the subnet is a fixed /24).

## 1. Threads and ownership

The server uses the same pattern as the client: two threads, each with its own libuv loop. They share only the generic `Bridge` (`vpn_common`) and the logger.

| Object | Thread |
|---|---|
| `ServerSupervisor`, signals, `AdminServer` (a command table on the shared `LineServer`), `UserManager`, `AuthorizedClients` (the file), `BundleWriter`, `ServerSettings`, `ServerNetworkSetup` (vpns0, forwarding, NAT, state file), `PrivilegeDropper` | main |
| `ServerEngine`: `Acceptor` (TCP listener, `RateLimiter`, `PendingConnection`s), `SessionTable`, `Session`s, `AddressPool` + leases, `TunRouter` (uv_poll on vpns0), `ClientReceiver`, `SessionControl`, `ServerSender` (one UDP socket), `Sweeper`, `AuthorizedSet` snapshot, `BufferPool` | network |

The vpns0 fd and the bound TCP and UDP sockets are created by main as root, before the privilege drop, and handed to the network thread at start. libuv adopts them with `uv_tcp_open` and `uv_udp_open`.

## 2. Bridge messages (server types)

**Commands, main → network**

| Command | Fields | Effect |
|---|---|---|
| SET_AUTHORIZED | full AuthorizedSet (pub, name, pinned_ip per user) | Replace the snapshot. Live sessions whose key isn't in the new set get `ERROR REVOKED` (request_id 0) + `CLOSE`. Pinned IPs apply from the next connection |
| KICK | pub | `ERROR REVOKED` + `CLOSE` to that session. The key stays authorized |
| QUERY_STATUS | request tag | Reply STATUS_RESULT |
| QUERY_SESSIONS | request tag | Reply SESSIONS_RESULT (one row per session) |
| STOP | | `CLOSE SHUTDOWN` to every session, close all handles, zeroize all keys, post STOPPED, exit the loop |

**Events, network → main**

| Event | Fields | Main thread action |
|---|---|---|
| SESSION_UP | name, fingerprint, tun IPs, peer address | Log `info` |
| SESSION_DOWN | name, reason | Log `info` |
| STATUS_RESULT / SESSIONS_RESULT | request tag, data | Reply to the admin client |
| FATAL | reason | Terminate (e.g. a vpns0 read error) |
| STOPPED | | Continue termination |

## 3. Connection handling (network thread)

1. **Accept:** `Acceptor` checks, in order:
   - `max_clients` (sessions + pending)
   - `handshakes_in_progress` (default 16)
   - `RateLimiter` (default 5 new handshakes per source IP per 10 s)

   If any check fails, it sends `HandshakeReject(SERVER_BUSY)` and closes the connection.
2. **AWAIT_HELLO** (10 s): validate the ClientHello (`02` §4.5: version and skew, no nonce cache). Send the ServerHello signed with the host key, and derive the keys.
3. **AWAIT_AUTH** (10 s): the first frame must be CLIENT_AUTH. Verify it against the `AuthorizedSet` snapshot. On failure, send `ERROR AUTH_FAILED` + `CLOSE`.
4. **Replace:** if `SessionTable.find_by_key` returns a live session, end it with `CLOSE SHUTDOWN` and release its addresses straight back to this key.
5. **Assign:** `AddressPool.assign(user)` (§4). If it fails, send `ERROR NO_ADDRESS` + `CLOSE`.
6. **Register:** `slot` = the client's IPv4 host number (2–254). Generate `session_id = (random 24 bits << 8) | slot` and store the session in `SessionTable.slots[slot]`.
7. **Send TUN_CONFIG** (`02` §6.1) with IPv4, IPv6 if enabled, and DNS if configured. Post SESSION_UP.

## 4. Address pool and leases

- **IPv4:** `subnet` is always a **/24** (default `10.8.0.0/24`). The server is `.1`, and the network and broadcast addresses are never assigned. Usable: `.2`–`.254`.
- **No hash maps.** Everything is indexed by the host number (the last octet):
  - `SessionTable.slots[256]`: session pointer or NULL
  - `AddressPool.used` (256-bit bitmap)
  - `AddressPool.leases[256]`: key + expiry
  - `pinned[256]`: which key owns a pinned address
- **Lookups:**
  - By IPv4 destination: `slots[last octet]`.
  - By IPv6 destination: `slots[last byte]`, after checking that the prefix is `subnet6` and the middle bytes are zero.
  - By session_id (UDP): `slots[id & 0xFF]`, then compare the whole id.
  - By key (only at auth, kick and revoke): a linear scan of at most 253 slots.
- **Assignment order:**
  1. The `ip=` pin from authorized_clients. It must be inside the subnet and not `.1`, which is checked on load.
  2. A held lease for this key.
  3. The lowest free address that isn't pinned to any user and isn't leased.
- **IPv6** (when `ipv6_enabled`): `subnet6` (default `fd00:8::/64`). The server is `::1`, and a client gets the prefix plus its IPv4 host number, for example `10.8.0.23` → `fd00:8::17` (23 = 0x17).
- **Lease:** when a session ends, its addresses stay reserved for that key for `lease_minutes` (default 5). `Sweeper` expires leases every 30 s.

## 5. Data path (network thread)

- **From a client** (`ClientReceiver`):
  1. TCP frames come from the session's own socket. UDP datagrams arrive in batches (`UV_UDP_RECVMMSG`) and are looked up by session_id. Decryption is in place.
  2. Replay check, then AEAD open (`02` §5). A bad UDP packet is dropped silently. A bad TCP packet is counted, and 10 failures in 10 s end the session.
  3. A valid packet resets the session's 40 s idle timer. A UDP packet also updates `udp_peer` (the client may roam) and sets `data_transport = UDP`, a TCP data packet sets it to TCP.
  4. Control goes to `SessionControl`.
  5. Data:
     - **Anti-spoof:** the IPv4 source must equal the session's tun_ip, or the IPv6 source its tun_ip6. Otherwise drop and count.
     - If the destination is another session's address: forward directly through `ServerSender` when `allow_client_to_client`, otherwise drop.
     - Everything else is written to vpns0, where the kernel routes it and NATs it to the internet.
- **To a client** (`TunRouter`):
  1. On vpns0 readable, read up to 64 packets until EAGAIN.
  2. Look up the destination address in `SessionTable`. With no session, drop.
  3. Seal in place and queue the frame for that session in the current burst.
  4. At the end of the burst, `ServerSender` flushes:
     - TCP: per session, one `uv_write` with all its frames (writev).
     - UDP: one `sendmmsg` call for all UDP frames of the burst.
- **ServerSender:**
  - Control frames always use TCP, except UDP_PROBE_PONG, which goes to the address the probe came from.
  - Data frames use `data_transport`: UDP to `udp_peer` (only if `udp_allowed`), otherwise TCP.
  - TCP data is dropped when the session's write queue is above 1 MiB.

## 6. Session control (network thread)

| Message | Response |
|---|---|
| HEARTBEAT | PONG |
| REKEY | Derive the new keys (`02` §7) and send REKEY_ACK under the old key. Accept both keys, keep **sending** with the old key until the first valid client packet under the new key_id, then switch and start the 10 s grace for the old receive key |
| UDP_REGISTER | Set `udp_allowed`, then UDP_REGISTER_ACK (test mode `--no-udp`: `ERROR UDP_UNAVAILABLE` with the same request_id) |
| UDP_PROBE (UDP) | UDP_PROBE_PONG to the sender, only if `udp_allowed` |
| FALLBACK_NOTICE | data_transport = TCP |
| CLOSE | End the session |

## 7. Session end

Stop the idle timer, clear `slots[slot]`, zeroize the keys, close TCP, release the addresses into a lease, post SESSION_DOWN. When the server ends a session itself, it first sends `CLOSE` with the reason (TIMEOUT, SHUTDOWN, REVOKED) as best effort.

## 8. Lifecycles (main thread)

**Startup**
1. Logger.
2. Check `geteuid() == 0`, else exit 1.
3. Load `server.conf`, the host key (0600) and authorized_clients. Any error means exit 1.
4. Crash recovery from the state file (`11` §5).
5. `ServerNetworkSetup.setup` (`11` §1).
6. Bind TCP and UDP, and bind the admin socket (then `chown` it to `process.user`).
7. `PrivilegeDropper.drop_to(process.user)` (`11` §4).
8. Start listening on the admin socket. Start the network thread with the fds and the AuthorizedSet.

**Termination** (SIGINT, SIGTERM, `shutdown`; runs once)
1. STOP, then wait for STOPPED (5 s timeout).
2. Join the network thread.
3. `ServerNetworkSetup.teardown`.
4. Truncate the state file to zero length and exit 0.

A FATAL event follows the same path and exits 1.

## 9. Error handling

| Condition | Action |
|---|---|
| Config, host key or authorized_clients invalid at startup | Exit 1 |
| Setup or bind failure | Teardown of what was done, exit 1 |
| `reload` with an invalid file | Keep the old list, `ERR invalid <line> <reason>` |
| Error on one session | End only that session |
| vpns0 read or write error other than EAGAIN | FATAL, terminate |
| Accept error | Log and continue (`EMFILE` → pause accepting for 1 s) |
