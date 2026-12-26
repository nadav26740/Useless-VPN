# 03 Client architecture

Diagrams: `SRD/client/client-flow-full.mermaid` (behaviour) and `SRD/client/uml/1-common.mermaid` through `5-state.mermaid` (structure).

## 1. Threads and ownership

There are two threads, and each has its own `uv_loop_t`. **A libuv handle is used only by the thread whose loop owns it.** The only shared object is the `Bridge`, plus the thread-safe logger.

| Object | Thread | Notes |
|---|---|---|
| `Supervisor`, state machine (`5-state.mermaid`) | main | |
| `uv_signal_t` SIGINT, SIGTERM | main | No raw signal handlers anywhere |
| `ControlServer` (Unix socket, vpnctl and GUI clients) | main | A command table on top of the shared `LineServer` from `vpn_loop` |
| `IFingerprintPrompt` (`TtyPrompt` / `ControlSocketPrompt`) | main | TTY if `isatty(STDIN_FILENO)`, otherwise the control socket |
| `SettingsManager`, `IConfigStore`, `Settings` | main | The network thread gets settings only through bridge commands |
| `NetworkSetup` (tun0, routes, DNS, IPv6, kill switch, state file) | main | Owns the tun0 fd and lends it to the network thread. The state file is the shared `StateFile` from `vpn_os` |
| `BackoffPolicy` + `uv_timer_t` | main | |
| `KnownHostsStore` | main | Main reads it for CONNECT and writes it after an accepted prompt. The network thread only gets a copy of one entry |
| `NetEngine`, `Session` | network | |
| `TcpTransport`, `UdpTransport` | network | Owned by the `Session`. `Sender` and `ControlModule` know which one carries the data |
| `OutgoingModule` (`uv_poll_t` on the tun0 fd) | network | Reads and writes tun0 |
| `IncomingModule`, `ControlModule`, `Sender` | network | |
| `BufferPool`, `PacketCodec`, `SessionKeys` | network | Single-threaded: no locks, and a plain (non-atomic) packet counter |

**Known-hosts check:** CONNECT carries the known_hosts entry for the server IP (if any). During the TLS handshake, before the client sends its own certificate, the network thread compares:

| Result | Action |
|---|---|
| Key matches | The handshake continues, with no thread round trip |
| Key differs | Post FATAL `HOST KEY CHANGED`, which terminates |
| Server unknown | Disconnect and post `FINGERPRINT_REQUEST{server_ip, server_pub}`. Main prompts (TTY or control socket), saves on accept, and sends CONNECT again |

## 2. Bridge messages

This is the `Bridge<Command, Event>` template from `vpn_loop`, shared with the server. Each direction has a queue protected by a mutex, plus a `uv_async_t` that wakes the receiving loop. The receiver handles everything that is queued, because `uv_async_send` calls can coalesce. Commands and events are `std::variant` types, and the client defines the ones below.

**Commands, main → network**

| Command | Fields | Effect |
|---|---|---|
| CONNECT | settings snapshot (server ip, ports, udp_enabled, rekey_interval_s, udp_silent_drop), client key path, the known_hosts entry for the server ip (if any) | Start the session state machine |
| START_DATA | tun_fd, tun_offload | Start `uv_poll` on tun0 and enable data forwarding. `tun_offload` says whether tun0 has offloads (`05` §2) |
| APPLY_SETTING | key, value | `tunnel.udp_enabled`: run the UDP switch (`02` §8). `tunnel.udp_silent_drop`, `tunnel.rekey_interval_s`: apply locally |
| STOP | send_close: bool, reason code | Send CLOSE if asked, `uv_close` every handle, zeroize keys, post STOPPED. If `send_close`, the loop exits afterwards |
| QUERY_STATS | query id | Post STATS with the packet and byte counters of every session since the thread started |

**Events, network → main**

| Event | Fields | Main thread action |
|---|---|---|
| FINGERPRINT_REQUEST | server_ip, server_pub | Only for a server not in known_hosts: prompt, then save and CONNECT again, or terminate on reject (§1) |
| SESSION_ESTABLISHED | the tunnel settings of TUN_CONFIG or WELCOME (IPv4, optional IPv6, optional pushed DNS list), transport, the server's protocol version and software version | Run NetworkSetup, then send START_DATA |
| SETTING_RESULT | key, applied: bool, reason | Save the config on success, reply to the CLI or GUI client, broadcast `EVENT setting` (only for `tunnel.udp_enabled`) |
| TRANSPORT_CHANGED | transport, reason (`udp_enabled`, `udp_disabled` or `fallback <CODE>`) | A running session moved its IP packets to another transport: broadcast `EVENT transport` (`04` §4) |
| STATS | query id, rx_packets, tx_packets, dropped, rx_bytes, tx_bytes | Answer the `status` command that sent QUERY_STATS. Main adds `since`, the wall-clock time of its last entry into RUNNING |
| CONNECTION_LOST | reason | Reconnect (§4.4) |
| FATAL | reason | Terminate (§4.5) |
| STOPPED | | Continue the pending reconnect or termination |

## 3. Network-thread modules

- **Session, connecting:** an async state machine, the `Session`'s phases: `tcp_connect → tls → tun_config_wait → transport_select → running`. Every wait has a timeout (`02` §10). `02` §4.4 says which failures are FATAL and which are CONNECTION_LOST. The client counts as connected only after TUN_CONFIG or WELCOME.
  - `tun_config_wait` waits for TUN_CONFIG in version 2 and for WELCOME in version 3 (`02` §4.6). In version 3 HELLO goes out in the same write as the end of the TLS handshake, and WELCOME is checked against it. A wrong or missing answer means CONNECTION_LOST.
- **OutgoingModule:** on tun0 readable, it reads up to `IO_BATCH` packets until EAGAIN. Each one goes into a pool buffer with headroom, is sealed in place with flags = 0x01, and the whole batch goes out with one `Sender::flush`. A read error other than EAGAIN or EINTR means FATAL. It also writes the server's packets to tun0 (dropped on EAGAIN).
  - The reads and writes are the shared `TunReader` and `TunWriter` (`vpn/os/tun_io.hpp`), which the server's workers use too.
  - **With TUN offloads** (decision C14, START_DATA says whether tun0 has them): every read and write starts with a virtio-net header. A read of up to 64 KB is cut into segments, and the burst ends after about `IO_BATCH` segments. TCP segments or UDP datagrams from the server that continue one another are joined into one write. The joined packet is written before any packet that doesn't continue it, after each UDP read burst and after each TCP read (`Session::flush_tun`), so packets keep their order. The rules are the server's (`09` §5): checksums are checked before joining, and if the kernel refuses a joined write, its segments go one by one and joining stops.
- **Sender:** the only writer to the sockets.
  - Data in TCP mode: dropped **before** `SSL_write` when more than `TCP_HIGH_WATER` is queued. The data frames of a batch are gathered into TLS records of up to 16 KB (`TlsSession::MAX_RECORD`), so a batch costs a few `SSL_write` calls instead of one per packet. A control frame first writes the data frames queued before it. The TLS output of the whole batch goes out in one `uv_write`.
  - Data in UDP mode: the batch is sent with one `sendmmsg`. Datagrams that the kernel refuses (EAGAIN) are dropped, and count in `dropped` and not in `tx_packets`. With UDP offloads (decision C15) datagrams of the same size in a row go as one `UDP_SEGMENT` message (`os::UdpSender`, `vpn/os/udp_io.hpp`).
  - **Spaced acknowledgements** (decision C18): when `tunnel.ack_spacing` is `on`, or `auto` and the UDP socket's own address is on a Wi-Fi interface (`vpn/os/wifi.hpp`: `/sys/class/net/<name>/phy80211` or `wireless`), IPv4 and IPv6 TCP segments with no data and no SYN, FIN, RST or URG wait in an `AckSpacer`. Each flush and a `loop::FineTimer` (a timerfd, since libuv's timers count milliseconds) take out 2 at a time, at least 0.4 ms apart, or up to 4 when the timer is late. Everything else goes at once. From 8 waiting on, a newer acknowledgement replaces the last one of its connection, unless that one or the new one has options other than timestamps (SACK), their flags differ, or the number isn't higher. Replaced ones count neither in `tx_packets` nor in `dropped`. At most 128 wait: a full queue sends its oldest at once. They are sealed when they leave, so packet numbers stay in order. It is decided again for every session.
  - Control frames: always `uv_write` on TCP, never dropped. UDP_PROBE is the exception: it goes over UDP.
  - A write error means CONNECTION_LOST.
- **UdpTransport:** one connected UDP socket per session. Its send and receive buffers are 4 MiB (`os::set_udp_buffers`, `UDP_SOCKET_BUFFER`): `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE`, or without `CAP_NET_ADMIN` `SO_SNDBUF` and `SO_RCVBUF`, which the kernel caps at `net.core.wmem_max` and `rmem_max`. The kernel's default of about 208 KB holds fewer than 100 full datagrams, and a link with real delay needs more: the burst is dropped, and the tunnelled TCP slows down.
- **IncomingModule:** TCP bytes go through TLS to `TcpFramer`, which yields frames. UDP is read with `uv_poll` and `recvmmsg` into pool buffers (`os::UdpReceiver`). With `UDP_GRO` (C15) a read is up to 64 KB of datagrams of the same size, cut into pool buffers, and the burst-done handler also runs after every 64 of them. Each datagram is checked for the session_id and opened in place (`02` §5). Tunnel data then goes to `OutgoingModule.write` and control to `ControlModule.handle`.
  - Bad UDP is dropped silently when `udp_silent_drop` is on.
  - A TLS error triggers CONNECTION_LOST.
  - EOF, a read error, CLOSE from the server, or an ERROR with request_id 0 also triggers CONNECTION_LOST.
  - An ERROR with a non-zero request_id goes to ControlModule as a negative reply.
- **ControlModule:**
  - Passive liveness (`02` §8): records the last valid receive time per channel (TCP, UDP). A 1 s tick sends HEARTBEAT or UDP_PROBE after `QUIET`, and acts after `DEAD`.
  - The rekey timer (`tunnel.rekey_interval_s`), plus the counter threshold.
  - The UDP switch on and off, and the fallback sequence (`02` §8), with a `UDP_SWITCH_TIMEOUT` timer. Only one switch at a time.
  - Posts SETTING_RESULT for `tunnel.udp_enabled`.

## 4. Lifecycles

### 4.1 Startup (main)
1. Logger to stderr.
2. Privilege check (`05-os-integration.md` §7). On failure, exit 1.
3. Load and validate the config. If it's invalid, exit 1.
4. Set up the main loop: signals and the control socket.
5. If a state file exists, restore it (`05-os-integration.md` §6).
6. Start the network thread.
7. Send CONNECT. The state becomes CONNECTING.

### 4.2 Connect → Running
1. For an unknown server, the network thread posts FINGERPRINT_REQUEST, and main prompts and connects again.
2. The network thread posts SESSION_ESTABLISHED. The state becomes NETWORK_SETUP.
3. Main runs `NetworkSetup.setup(settings, tun_config)`. If tun0 is already up (the kill switch kept it), `setup` only updates the addresses and routes that changed.
4. Main sends START_DATA. The state becomes RUNNING, the backoff resets and `EVENT state RUNNING` is broadcast.

### 4.3 Settings change (main + network)
This follows the "Settings change" subgraph in `SRD/client/client-flow-full.mermaid`:
1. A command from the control socket goes to `SettingsManager.request`.
2. If local validation fails, reply `ERR invalid <reason>` and change nothing (decision C11).
3. Local-only settings are applied and saved, and `OK` is sent.
4. For `tunnel.udp_enabled`, main sends APPLY_SETTING and waits for SETTING_RESULT, then saves and replies `OK` or `ERR rejected <reason>`.
5. A second `tunnel.udp_enabled` change while one is in progress gets `ERR busy`.

### 4.4 Reconnect (main)
On CONNECTION_LOST, if the client isn't already reconnecting or terminating:
1. The state becomes RECONNECTING.
2. Main sends STOP(send_close = false) and waits for STOPPED.
3. Kill switch off: tear down tun0, routes, DNS and IPv6, and remove the state file. Kill switch on: keep everything.
4. Arm the backoff timer with `BackoffPolicy::next_delay_ms()`. When it fires, send CONNECT.

### 4.5 Termination (main, runs once)
1. The state becomes TERMINATING.
2. Main sends STOP(send_close = true, reason) and waits for STOPPED, with a 3 s timeout.
3. Join the network thread.
4. `NetworkSetup.teardown(keep = false)`: kill switch rules, tun0, routes, DNS and IPv6, then delete the state file.
5. Close the control socket, zeroize any remaining secrets, log the reason.
6. Exit with code 0 for a signal or CLI disconnect, 1 for a fatal error.

## 5. Error handling matrix

| Condition | Where detected | Action |
|---|---|---|
| TCP connect failure or timeout | network | CONNECTION_LOST, then reconnect |
| TLS failure, EOF or timeout before TUN_CONFIG or WELCOME, a server that needs something this client doesn't know (`UNSUPPORTED`) | network | CONNECTION_LOST, then reconnect with the kill switch kept |
| Host key changed, fingerprint rejected | main | Terminate |
| AUTH_FAILED | network | FATAL, then terminate |
| NetworkSetup failure | main | Terminate (the teardown undoes partial steps) |
| Nothing valid on TCP for `DEAD` (30 s), socket EOF or error, server CLOSE or fatal ERROR, REKEY timeout, TLS error, protocol error | network | CONNECTION_LOST, then reconnect |
| Nothing valid on UDP for `DEAD` in UDP mode | network | Fall back to TCP (no reconnect) |
| tun0 read or write error other than EAGAIN | network | FATAL, then terminate |
| Setting fails local validation | main | Reply `ERR invalid <reason>`, keep running |
| SIGINT, SIGTERM, `disconnect` command | main | Terminate (exit 0) |

## 6. Logging

`ILogger` with levels `error`, `warn`, `info` and `debug`. It's thread safe (one mutex), and each line has an ISO-8601 UTC timestamp, the level and the thread name (`main` or `net`). Never log keys, secrets or packet payloads. Log one line per state change, reconnect reason, setting change and transport switch.
