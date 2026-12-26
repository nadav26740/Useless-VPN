# 09 Server architecture (`vpn-server`)

The server implements the server side of `02-protocol.md` on top of `vpn_common`, `vpn_loop` and `vpn_os`.

**Scale target:** 100 concurrent clients, with a hard maximum of `max_clients` (default 250, at most 253 because the subnet is a fixed /24).

## 1. Threads and ownership

One main thread plus N **workers** (`server.workers`, default min(4, CPU cores), 1–16). Every thread has its own `EventLoop`.

| Object | Thread |
|---|---|
| `ServerSupervisor`, signals, `AdminServer`, `UserManager`, `AuthorizedClients` (the file), `ServerSettings`, `ServerNetworkSetup`, the privilege drop | main |
| One `ServerEngine` per worker: `Acceptor`, its `ServerSession`s, `TunRouter`, `ClientReceiver`, `ServerSender`, `Sweeper`, `BufferPool`, and a snapshot of the authorized keys | that worker |
| `SessionRegistry` (with `AddressPool`, leases and `RateLimiter`) | shared, one mutex |
| `HandoverQueue`, one per worker | shared, one mutex each |

**Rules**
- A session belongs to the worker that accepted its TCP connection. Only that worker touches its keys, its TLS connection and its counters.
- The registry mutex is taken only when clients connect or leave, and for admin queries. The data path reads a lock-free array, `std::array<std::atomic<uint8_t>, 256>`, that maps slot → worker.

**Sockets and TUN queues.** Each worker has a TCP listener, a UDP socket and a `vpns0` queue (`IFF_MULTI_QUEUE`). The TCP and UDP sockets of all workers share their ports with `SO_REUSEPORT`.
- **Main creates all of them as root, in worker order,** before the privilege drop, and hands each worker its file descriptors. The order matters because the UDP filter picks a socket by its bind order, and the sockets must have the same owner.
- The UDP sockets have 4 MiB send and receive buffers (`os::set_udp_buffers`, as on the client, `03` §3). If the kernel gives less, the server logs a warning.
- The UDP sockets get a classic BPF filter (`SO_ATTACH_REUSEPORT_CBPF`) that returns the worker byte of `session_id` (offset 2 of the UDP payload).

**Single instance.** The server takes an exclusive `flock` on the state file's lock file before crash recovery, and creates the first `vpns0` queue with `IFF_TUN_EXCL`. Otherwise `SO_REUSEPORT` would let a second server share the ports silently.

## 2. Bridge messages

One `Bridge` per worker connects it to main.

| Command (main → worker) | Effect |
|---|---|
| SET_AUTHORIZED | Sent to every worker. Replace the key snapshot. Live sessions whose key is gone get `ERROR REVOKED` (request_id 0) + `CLOSE` |
| END_SESSION | Sent to the worker that owns the session. For `kick`: `ERROR REVOKED` + `CLOSE`, and the key stays authorized. For a session that was replaced on another worker: `CLOSE NORMAL` |
| QUERY_STATUS, QUERY_SESSIONS | Sent to every worker. Main combines all replies before it answers the admin client |
| STOP | `CLOSE SHUTDOWN` to every session, then release all handles and stop the loop |

| Event (worker → main) | Main thread action |
|---|---|
| SESSION_UP, SESSION_DOWN | Log `info` |
| REPLACED | A key logged in on this worker while its old session lives on another one (§3 step 4): send that worker END_SESSION |
| STATUS_RESULT, SESSIONS_RESULT | Combine, then reply to the admin client |
| FATAL | Terminate (e.g. a `vpns0` read error) |
| STOPPED | Continue termination |

## 3. Connecting (worker)

1. **Accept.** Check `max_clients`, `handshakes_in_progress` and `RateLimiter`. If any check fails, close the TCP connection before TLS. The client retries later.
2. **TLS handshake** within 10 s (`02` §4). ALPN picks protocol version 3 or 2.
3. **Check the client's key** against the worker's snapshot. If it isn't authorized, send `ERROR AUTH_FAILED` + `CLOSE`, without reading its HELLO.
   - **Version 2:** steps 4 and 5 follow in the same callback, so nothing can revoke the key in between.
   - **Version 3:** the session waits in the state `hello_wait` for HELLO (`02` §4.6), usually already in the same TCP read. It keeps its handshake slot, and the 10 s still count from the accept: then `CLOSE TIMEOUT`. If SET_AUTHORIZED removes the key meanwhile, the session ends with `ERROR REVOKED`. After HELLO the server makes its choices, and steps 4 and 5 follow in one callback.
4. **Claim a slot:** `SessionRegistry::claim(key, worker)` returns the slot, its **generation** and the session_id.
   - If the same key has a live session, the new session takes over its slot and address at once, with a new generation. The old owner's worker is told to end the old session, which gets `CLOSE NORMAL`. The new session doesn't wait for it.
   - With no free address: `ERROR NO_ADDRESS` + `CLOSE`.
5. **Send TUN_CONFIG** (`02` §6.1) or **WELCOME** (`02` §4.6) and post SESSION_UP.

When a session ends, it calls `SessionRegistry::release(slot, generation)`. An old generation is ignored, so a replaced session can't remove the route of the new one.

## 4. Address pool and leases

- **IPv4:** `subnet` is always a **/24** (default `10.8.0.0/24`). The server is `.1`. Usable: `.2`–`.254`. **slot = last octet.**
- **Assignment order:**
  1. The `ip=` pin from authorized_clients.
  2. A held lease for this key.
  3. The lowest free address that isn't pinned or leased.
- **IPv6** (when `ipv6_enabled`): `subnet6` plus the IPv4 host number, e.g. `10.8.0.23` → `fd00:8::17`.
- **Lease:** when a session ends, its address stays reserved for that key for `lease_minutes` (default 5).

## 5. Data path (worker)

**From a client** (`ClientReceiver`)
1. UDP is read with `uv_poll` and `recvmmsg` into pool buffers, up to 64 at a time (`os::UdpReceiver`, `vpn/os/udp_io.hpp`). With `UDP_GRO` (S19) each of the 64 messages can be up to 64 KB of one client's datagrams, which are cut into pool buffers; after every 64 datagrams the worker flushes vpns0 and the sends, as at the end of a read without GRO. The session is found by slot, then the whole session_id is compared. Open in place (`02` §5). Bad packets are dropped silently.
2. TCP frames come out of the session's TLS connection.
3. A valid packet resets the 40 s idle timer. A UDP packet also updates `udp_peer` (the client may roam).
4. **Anti-spoof:** the source address must be the session's own. Otherwise drop and count.
5. The destination decides where it goes: another client's address means forward it if `allow_client_to_client`, otherwise drop. Everything else is written to this worker's `vpns0` queue.

**To a client** (`TunRouter`)
1. Read up to 64 packets from the worker's `vpns0` queue.
2. Find the owner by slot. No session means drop.
3. **Own session:** encrypt and send. **Another worker's session:** copy the packet into that worker's `HandoverQueue` and wake it. The queue has fixed-size slots with their own storage, and a full queue drops the packet. Pool buffers never cross threads.

**Sending** (`ServerSender`)
- UDP: one `sendmmsg` for the whole burst. With UDP GSO (S19) the datagrams for one client in a row that have the same size (the last may be shorter), up to 64 of them and 64 KB, go as one message with `UDP_SEGMENT` (`os::UdpSender`). If the kernel refuses one (`EIO`, `EINVAL`), its datagrams go one by one and the worker stops joining for good.
- **UDP pacing** (S21, `UdpPacer`): with `udp_rate_mbit` above 0 each client's packets first wait in a queue of their own. Every flush, and a timer of 1 ms or more while anything waits, takes out what the client's rate allows. A client that had nothing waiting may send 1 ms worth at once, one with packets waiting up to 4 ms, which makes up for a late timer. A queue holds 25 ms at full rate, 64 to 1024 packets, and all queues of a worker 4096, for which its `BufferPool` has extra buffers. A full queue drops the packet and counts it in the session's `dropped`. Packets are sealed when they leave the queue, so their numbers stay in order. When the client moves to TCP its queue is sent there first. Control messages don't wait.
- TCP: check `TCP_HIGH_WATER` **before** `SSL_write`, then one `uv_write` with all the TLS output of the burst. Data frames in a row for the same session are gathered into one TLS record of up to 16 KB (`TlsSession::MAX_RECORD`). The record goes to TLS when a frame for another session comes, when it is full, before a control message or a direct write for that session, and at the flush. If its session has ended by then, the record is dropped.
- **Counting drops:** `tx_packets` has only the datagrams that the kernel took. Refused ones (a full socket buffer) count in the session's `dropped`. `dropped` in `status` also has packets that a full vpns0 refused, and those that a full handover queue refused, counted once, by the worker that handed them over. Each `status` query logs the parts per worker at `debug`.
- Control messages use TCP, except UDP_PROBE_PONG.

**With TUN offloads** (decision S18, `vpn/offload.hpp`). Every read and write of `vpns0` starts with a 10-byte virtio-net header. The reads and writes are `TunReader` and `TunWriter` (`vpn/os/tun_io.hpp`), shared with the client (`03` §3).
- Read (`TunRouter`): one `readv` into a pool buffer, then a 64 KB buffer for whatever doesn't fit. A packet without GSO has its checksum completed if the kernel marked it `NEEDS_CSUM`, then goes on as before. A TCP super-packet is cut by `GsoSplitter` into pool buffers the way the kernel's `tcp_gso_segment` would (IP length and ID, IPv4 header checksum, sequence number, FIN and PSH only on the last segment, CWR only on the first, full TCP checksum). A UDP super-packet (`UDP_L4`, when a program sends with `UDP_SEGMENT`) is cut into datagrams the same way, each with its own UDP length and checksum. A header the server never asked for (UFO, a tunnel type, a checksum position outside the packet) or a packet that doesn't parse is dropped and counted. A wakeup reads until it has about 64 packets (segments, not reads), as without offloads: 64 reads of 64 KB would pass `TCP_HIGH_WATER` before the flush and drop most of it.
- Write (`ClientReceiver`): `Coalescer` joins TCP segments that continue the open packet exactly (same addresses, ports, IP fields, ACK, window and options, next sequence number and IPv4 ID, only ACK and PSH, right checksums, payload at most the first one's). It joins UDP datagrams of one flow the same way: same addresses, ports and IP fields, a checksum that is right and not 0, payload at most the first one's, at most 64 of them. Their IPv4 ID must count up only when DF is clear. With DF the ID means nothing (RFC 6864) and many senders leave it 0, so the kernel may send the datagrams on with other IDs. A shorter payload ends the packet. The joined packet is written with `NEEDS_CSUM` and a GSO header, at most 64 KB. Other packets are written alone after an empty header. The open packet is written before any packet that doesn't continue it, at the end of a UDP burst, and at the end of each TLS read (`flush_tun()`), so packets keep their order.
- Segments with a wrong checksum are never joined: otherwise the kernel's checksum of the joined packet would hide the damage.
- If the kernel refuses a joined packet (`EINVAL`), its segments are written one by one and the worker stops joining for good. After a refused UDP packet it stops joining only UDP, since a kernel before 6.2 still takes the TCP ones. Any other write error is fatal as before.

## 6. Session control (worker)

| Message | Response |
|---|---|
| HEARTBEAT | PONG |
| REKEY | `02` §7 |
| UDP_REGISTER | Set `udp_allowed`, then UDP_REGISTER_ACK (test mode `--no-udp`: `ERROR UDP_UNAVAILABLE` with the same request_id) |
| UDP_PROBE (UDP) | UDP_PROBE_PONG to the sender, only if `udp_allowed` |
| FALLBACK_NOTICE | Send data over TCP |
| CLOSE | End the session |

## 7. Lifecycles (main thread)

**Startup**
1. Logger. Check `geteuid() == 0`, else exit 1.
2. Load `server.conf`, the host key (0600) and authorized_clients. Any error means exit 1.
3. Take the instance lock, then run crash recovery (`11` §5).
4. `ServerNetworkSetup::setup` (`11` §1), then create every socket and TUN queue (§1), and bind the admin socket.
5. `os::drop_privileges(process.user)`. This comes **before any other thread exists**.
6. Start the workers, then the admin socket.

**Termination** (SIGINT, SIGTERM, `shutdown`; runs once)
1. Stop all handovers: mark every queue closed, so no worker wakes another one.
2. STOP to every worker. Wait for every STOPPED (5 s timeout) and join the threads.
3. `ServerNetworkSetup::teardown`, truncate the state file, exit 0.

A FATAL event follows the same path and exits 1.

## 8. Error handling

| Condition | Action |
|---|---|
| Config, host key or authorized_clients invalid at startup | Exit 1 |
| Setup or bind failure | Undo what was done, exit 1 |
| `reload` with an invalid file | Keep the old list, `ERR invalid <line> <reason>` |
| Error on one session | End only that session |
| `vpns0` read or write error other than EAGAIN | FATAL, terminate |
| Accept error | Log and continue (`EMFILE`: pause accepting for 1 s) |
