# 03 Client architecture

Diagrams: `client/client-flow-full.mermaid` (behaviour) and `client/uml/1-common.mermaid` through `5-state.mermaid` (structure).

## 1. Threads and ownership

There are two threads, and each has its own `uv_loop_t`. **A libuv handle is used only by the thread whose loop owns it.** The only shared object is `ThreadBridge`, plus the thread-safe logger.

| Object | Thread | Notes |
|---|---|---|
| `Supervisor`, state machine (`5-state.mermaid`) | main | |
| `uv_signal_t` SIGINT, SIGTERM | main | No raw signal handlers anywhere |
| `ControlServer` (Unix socket, vpnctl and GUI clients) | main | |
| `IFingerprintPrompt` (`TtyPrompt` / `ControlSocketPrompt`) | main | TTY if `isatty(STDIN_FILENO)`, otherwise the control socket |
| `SettingsManager`, `IConfigStore`, `Settings` | main | The network thread gets settings only through bridge commands |
| `NetworkSetup` (tun0, routes, DNS, IPv6, kill switch, state file) | main | Owns the tun0 fd and lends it to the network thread |
| `BackoffPolicy` + `uv_timer_t` | main | |
| `KnownHostsStore` | main | The host-key check is done on main, via a FINGERPRINT_REQUEST or a lookup command |
| `NetEngine`, `SessionEstablisher`, `Session` | network | |
| `TransportManager`, `TcpTransport`, `UdpTransport` | network | |
| `OutgoingModule` (`uv_poll_t` on the tun0 fd) | network | Reads and writes tun0 |
| `IncomingModule`, `ControlModule`, `Sender` | network | |
| `BufferPool`, `PacketCodec`, `SessionKeys` | network | Single-threaded, so no locks needed |

**Known-hosts lookup:** after ServerHello verifies, the network thread posts `FINGERPRINT_REQUEST{server_ip, server_pub}`. Main looks the key up in known_hosts:

| Lookup result | What main does |
|---|---|
| Key matches | Replies `FINGERPRINT_ANSWER{accepted}` straight away |
| Key differs | Terminates with HOST KEY CHANGED |
| Server unknown | Prompts (TTY or control socket), saves on accept, then answers |

## 2. ThreadBridge messages

Each side has a ring protected by a mutex, plus a `uv_async_t` that wakes the receiving loop. The handler drains the whole ring, because `uv_async_send` calls can coalesce.

**Commands, main → network**

| Command | Fields | Effect |
|---|---|---|
| CONNECT | settings snapshot (server ip, ports, udp_enabled, mtu, intervals, udp_silent_drop), client key path | Start the session state machine |
| FINGERPRINT_ANSWER | accepted: bool | Continue to client auth, or fail the session |
| START_DATA | tun_fd, mtu | Start `uv_poll` on tun0 and enable data forwarding |
| APPLY_SETTING | key, value, needs_server_ack: bool | Negotiate with the server or apply locally (e.g. `udp_silent_drop`) |
| STOP | send_close: bool, reason code | Send CLOSE if asked, `uv_close` every handle, zeroize keys, post STOPPED. If `send_close`, the loop exits afterwards |

**Events, network → main**

| Event | Fields | Main thread action |
|---|---|---|
| FINGERPRINT_REQUEST | server_ip, server_pub | Look up the host key, or prompt (§1) |
| SESSION_ESTABLISHED | tun_ip, prefix_len, features, tun_ip6, prefix6_len (if features bit0), transport | Run NetworkSetup, then send START_DATA |
| SETTING_RESULT | key, applied: bool, reason | Save the config on success, reply to the CLI or GUI client, broadcast `EVENT setting` |
| CONNECTION_LOST | reason | Reconnect (§4.4) |
| FATAL | reason | Terminate (§4.5) |
| STOPPED | | Continue the pending reconnect or termination |

## 3. Network-thread modules

- **SessionEstablisher:** an async state machine: `TCP_CONNECT → HANDSHAKE → HOSTKEY_WAIT → CLIENT_AUTH → TUNCFG_WAIT → TRANSPORT_SELECT → DONE`. Every wait has a `uv_timer_t` timeout (`02-protocol.md` §10). On failure it posts CONNECTION_LOST if the TCP connect failed or timed out, and FATAL for anything else.
- **OutgoingModule:** on tun0 readable, it reads up to `SEND_BATCH` packets until EAGAIN. Each one goes into a pool buffer with headroom, is sealed with flags = 0x01, and goes to `Sender.send_data`. A read error other than EAGAIN or EINTR means FATAL.
- **Sender:** the only writer to the sockets.
  - Data in TCP mode: dropped when `uv_stream_get_write_queue_size > TCP_HIGH_WATER`, otherwise framed and sent with `uv_write`. The buffer goes back to the pool in the write callback.
  - Data in UDP mode: `uv_udp_try_send`, dropped on EAGAIN.
  - Control frames: always `uv_write` on TCP, never dropped. UDP_PROBE is the exception: it goes over UDP.
  - A write error means CONNECTION_LOST.
- **IncomingModule:** TCP bytes go to `TcpFramer`, which yields frames. UDP datagrams are checked for the session_id. Then: open (§5 receive order), and then tunnel data goes to `write(tun_fd)` (dropped on EAGAIN) while control goes to `ControlModule.handle`.
  - Bad UDP is dropped silently when `udp_silent_drop` is on.
  - Bad TCP is counted, and `TCP_FAIL_LIMIT` triggers CONNECTION_LOST.
  - EOF, a read error, CLOSE from the server, or an ERROR with request_id 0 also triggers CONNECTION_LOST.
  - An ERROR with a non-zero request_id goes to ControlModule as a negative reply.
- **ControlModule:**
  - The heartbeat timer, with UDP probes in UDP mode.
  - The rekey timer, plus the counter threshold.
  - At most one pending setting, with a `SETTINGS_ACK_TIMEOUT` timer.
  - The UDP switch and fallback sequence (`02-protocol.md` §8).
  - Posts SETTING_RESULT.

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
1. The network thread posts FINGERPRINT_REQUEST and main answers it.
2. The network thread posts SESSION_ESTABLISHED. The state becomes NETWORK_SETUP.
3. Main runs `NetworkSetup.setup(settings, tun_config)`. If tun0 is already up (the kill switch kept it), it calls `update_address` when the IP changed.
4. Main sends START_DATA. The state becomes RUNNING, the backoff resets and `EVENT state RUNNING` is broadcast.

### 4.3 Settings change (main + network)
This follows the "Settings change" subgraph in `client-flow-full.mermaid`:
1. A command from the control socket goes to `SettingsManager.request`.
2. If local validation fails, reply `ERR invalid <reason>` and change nothing (decision C11).
3. Local-only settings are applied and saved, and `OK` is sent.
4. For server-affecting settings, main sends APPLY_SETTING and waits for SETTING_RESULT, then saves and replies `OK` or `ERR`.
5. A second change while one is pending gets `ERR busy`.
6. After an applied `tunnel.mtu` change, main also updates the tun0 MTU.

### 4.4 Reconnect (main)
On CONNECTION_LOST, if the client isn't already reconnecting or terminating:
1. The state becomes RECONNECTING.
2. Main sends STOP(send_close = false) and waits for STOPPED.
3. Kill switch off: tear down tun0, routes, DNS and IPv6, and remove the state file. Kill switch on: keep everything.
4. Arm the backoff timer with `BackoffPolicy.next_delay()`. When it fires, send CONNECT.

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
| HandshakeReject, bad ServerHello, bad signature, clock skew | network | FATAL, then terminate |
| Host key changed, fingerprint rejected | main | Terminate |
| AUTH_FAILED, no TUN_CONFIG in time | network | FATAL, then terminate |
| NetworkSetup failure | main | Terminate (the teardown undoes partial steps) |
| 3 heartbeats missed, socket EOF or error, server CLOSE or ERROR, REKEY timeout, TCP_FAIL_LIMIT, protocol error | network | CONNECTION_LOST, then reconnect |
| UDP probe failures | network | Fall back to TCP (no reconnect) |
| tun0 read or write error other than EAGAIN | network | FATAL, then terminate |
| Setting fails local validation | main | Reply `ERR invalid <reason>`, keep running |
| SIGINT, SIGTERM, `disconnect` command | main | Terminate (exit 0) |

## 6. Logging

`ILogger` with levels `error`, `warn`, `info` and `debug`. It's thread safe (one mutex), and each line has an ISO-8601 UTC timestamp, the level and the thread name (`main` or `net`). Never log keys, secrets or packet payloads. Log one line per state change, reconnect reason, setting change and transport switch.
