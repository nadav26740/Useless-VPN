# 08 Testing

## 1. Unit tests (`tests/unit/<library>`, run by `ctest`, no root)

Each file is one executable using `tests/test_main.hpp`, which provides `TEST`, `ASSERT_*`, `EXPECT_*` (for callbacks and other threads) and `SKIP`. New files are found automatically.

| Test file | Covers | Must include |
|---|---|---|
| `test_crypto.cpp` | `vpn/crypto.hpp` | RFC 5869, RFC 7748, RFC 8032 and AES-256-GCM known answers, tampering, all-zero X25519 output (done in stage 0) |
| `test_packet.cpp` | Header encode/decode, PacketCodec | 10-byte layout big-endian, nonce = 4 zero bytes + counter, reserved flag bits → reject, in-place seal/open gives the same bytes as out-of-place |
| `test_replay.cpp` | ReplayWindow | In order, duplicate, out of order within 2048, too old, large jump, update only on success |
| `test_keys.cpp` | SessionKeys | Counters, rekey derivation, server send switch only after the first packet under the new key, old key dropped `KEY_GRACE` after that, threshold on sent and received counters, keys never derived twice |
| `test_tls_session.cpp` | TLS login over in-memory pairs | Both keys seen, unknown and changed host key fail before the client sends its certificate, missing or non-Ed25519 certificate fails, expired dates accepted, wrong ALPN fails, the newest common protocol version is used in all four pairs of old and new, a version that wasn't offered fails, exporter equal on both sides |
| `test_control_msg.cpp` | All 12 control message types | Encode/decode round trip, TUN_CONFIG in all four feature combinations, wrong payload_len → error, types 0x03 and 0x0E and above → error in version 2. In version 3: unknown types reported with their request_id, TUN_CONFIG unknown, HELLO and WELCOME known |
| `test_hello.cpp` | HELLO and WELCOME fields | Exact bytes, any order, missing and repeated fields, unknown fields ignored, unknown critical fields named, every cut and wrong size → error, reserved values random and ignored, the server's choice and the client's check of it |
| `test_framing.cpp` | TcpFramer, UdpFramer | A frame split byte by byte, two frames in one read, len 0 and len > 4096 → error, session_id prefix |
| `test_buffer.cpp` | BufferPool | Exhaustion returns NULL, release/acquire reuse, headroom respected |
| `test_ini.cpp` | INI parser and writer | Comments, trimming, booleans, duplicates, unknown keys. Saving a changed value keeps every comment and blank line byte-identical, keeps the trailing comment on the changed line, appends missing keys and sections |
| `test_settings.cpp` | Registry | Ranges, the `runtime_mutable` and `needs_server` flags for every key in `04` §2 |
| `test_control_module.cpp` | ControlModule with an injected clock: liveness, UDP switch, rekey | Quiet 10 s → HEARTBEAT, any packet resets, 30 s → CONNECTION_LOST; UDP channel independent (quiet → UDP_PROBE, 30 s → fallback). Switching to UDP and back, every way it can fail, one switch at a time. Rekey over TCP and UDP, REKEY_FAILED retried, no answer → CONNECTION_LOST |
| `test_udp_counters.cpp` | The client's `Sender` and `UdpTransport` when the kernel refuses datagrams | They count as dropped, not as sent |
| `test_ack_spacer.cpp`, `test_wifi.cpp` | AckSpacer, `Sender` with it, Wi-Fi detection | Only bare acknowledgements wait, malformed packets never do, groups leave at the interval, a newer one replaces an older one but never a SACK or a duplicate, a full queue loses nothing, unknown interfaces are not Wi-Fi |
| `test_keyfile.cpp` | Key files | base64 seed load, permission check (0600 required), known_hosts parse, fingerprint format `SHA256:` |
| `test_backoff.cpp` | BackoffPolicy with injected randomness | 1, 2, 4 … 60, 60, each delay 50–100% of that, then reset |
| `test_ctlproto.cpp` | Control-socket line parser | Every command in `04` §4, overlong line, bad command |
| `test_json.cpp` | `vpn/json.hpp` | Quotes, backslashes and every control character escaped (`\u00XX`), UTF-8 copied, member order, numbers up to 2^64−1, null, booleans, the nested `settings` object |
| `test_vpnctl_control.cpp`, `test_vpnctl_offline.cpp` | The real vpnctl against a ControlServer with fake actions, and offline | Text output of every command; with `--format=json` every command and every event, the client's `ERR` codes on exit 1, `no_access`, `not_running` (ENOENT and ECONNREFUSED), `usage` and `io` on exit 2, nothing on stderr but the usage text, escaping, `get` without a key in both formats against the client's own key list, `import` and `keygen` |
| `test_bridge.cpp` | Shared Bridge | Messages cross threads in order in both directions (two threads, two loops), coalesced wakeups drain everything |
| `test_line_server.cpp` | Shared LineServer | Command table dispatch, several clients, reply order, `ROW` lists, 1024-byte limit |
| `test_state_file.cpp` | Shared StateFile | Record, reload, undo in reverse order, clear, rewrite through a kept fd |
| `test_bundle.cpp` | Bundle writer and reader | Round trip, marker order, unknown header, `vpnctl import` writes 0600 key, replaces the known_hosts line, refuses to overwrite client.conf or client_key without `--force`, points client.conf `[paths]` at `--dir` (made absolute) |
| `test_authorized.cpp` | authorized_clients | Names (rule, unique), keys unique, `ip=` pin inside subnet / not server / unique, comment-preserving save, add and remove |
| `test_address_pool.cpp` | AddressPool | Order pin → lease → lowest free; pinned addresses never given to others; lease expiry after 5 min; IPv6 host mapping (10.8.0.23 → fd00:8::17); exhaustion |
| `test_session_registry.cpp` | SessionRegistry | Same-key replacement across workers, `release` with an old generation is ignored, owner array follows, limits |
| `test_rate_limit.cpp` | RateLimiter | 6th handshake from one IP in 10 s refused, the window slides, pruning |
| `test_admin_proto.cpp` | Admin line protocol | Every command in `10` §6, `OK count=` + `ROW` framing, bad command |
| `test_offload.cpp` | `vpn/offload.hpp` | Checksums against a slow RFC 1071 reference, partial checksum completion, splitting like `tcp_gso_segment` (lengths, IDs, sequence, FIN/PSH/CWR), split(coalesce(x)) = x for IPv4 and IPv6, every field that must stop joining, bad checksums never joined, the 64 KB limit. The same for UDP datagrams, plus the ID rule with and without DF, no joining without a checksum, the limit of 64 datagrams |
| `test_net_engine.cpp` (session start) | The client against a hand-driven server of version 3 or 2 | HELLO only in version 3 and only once, both versions reach a session over TCP and UDP, every wrong answer to HELLO (also a packet, TUN_CONFIG, an unknown type, a choice that wasn't offered, an unknown critical field) loses the connection with the right ERROR, a missing WELCOME times out, unknown messages are ignored in version 3 only |
| `test_server_session.cpp` (session start) | The server against clients of version 3 and 2 | WELCOME or TUN_CONFIG, a newer client's extra offers are ignored, only HELLO may come first, `hello_wait` holds the handshake slot and times out, a key revoked before HELLO, a second HELLO, an unknown request gets `ERROR UNSUPPORTED` in version 3 and ends a version 2 session |
| `test_net_engine.cpp` (offload tests) | The client's tun0 with offloads | A super-packet from tun0 reaches the server as segments, and the server's segments of one TCP read reach tun0 in one write, over TCP and UDP |
| `test_network_setup.cpp` (client and server) | Opening the TUN with offloads | Offloads by default, none when the setting is off, plain TUN when the kernel refuses (with the reason), a tun0 kept across a reconnect keeps them |
| `test_tun_offload.cpp` | TunRouter and ClientReceiver with offloads, on a fake vpns0 that carries virtio-net headers | A super-packet reaches the client as segments, a partial checksum is completed, UFO and bad checksum positions are dropped, a UDP super-packet reaches the client as datagrams, TCP and UDP joined in one burst keep their order, a refused UDP write stops only UDP joining, a UDP burst and the TCP frames of one read become one write, other packets get an empty header, a refused write falls back to segments and stops joining |
| `test_udp_io.cpp` | `os::UdpSender` and `os::UdpReceiver` on loopback | GSO runs arrive as the same datagrams with and without GRO, mixed sizes and peers keep their order, a refused GSO message goes one by one and GSO stops, more than a batch is sent in chunks |
| `test_server_sender.cpp`, `test_server_session.cpp` (UDP offload tests) | ServerSender with GSO, ClientReceiver with GRO | A GSO burst reaches the client as separate sealed datagrams; 100 datagrams sent with GSO reach vpns0 through GRO in order, none dropped |
| `test_udp_pacer.cpp`, `test_server_sender.cpp` (pacing tests) | UdpPacer, ServerSender | A burst leaves at the rate and in order, pauses save up no more than the limits, each client has its own rate and queue, full queues drop, a new session in a slot gets no old packets, 1 to 100000 Mbit/s |
| `test_key_exchange.cpp` | `vpn/key_exchange.hpp` | Names of the modes and key exchanges, only a missing ML-KEM is a problem (`02` §4.1) |
| `test_line_proto.cpp`, `test_values.cpp`, `test_log.cpp`, `test_base.cpp`, `test_uv.cpp` | Small shared parts: text lines, config values, the logger, files and descriptors, the libuv wrappers | Limits, bad input, messages from two threads stay whole, a timer that destroys itself |
| `test_known_hosts.cpp`, `test_prompt.cpp` | KnownHostsStore and the fingerprint prompts | Keys are saved and never replaced, a malformed file is reported; yes, no, other answers, end of input, one question at a time |
| `test_supervisor.cpp` | The client's main thread with a fake system and no server | The lifecycles of `03` §4 |
| `test_slots.cpp`, `test_handover.cpp`, `test_udp_steering.cpp` | Session ids and workers | The worker byte where the UDP filter reads it, each datagram reaches its worker, packets cross threads in order, a full queue drops and counts |
| `test_tun_router.cpp`, `test_client_receiver.cpp` | The server's data path without offloads | Slot lookup, handover, spoofed and bad packets dropped, client-to-client only when allowed |
| `test_server_settings.cpp`, `test_user_manager.cpp`, `test_server_engine.cpp`, `test_echo_tun.cpp` | server.conf, users, one worker driven through its bridge, `--no-tun` | The example config is valid, bad values refused, a failed save leaves no bundle, a start failure sends FATAL then STOPPED |
| `test_vpnserverctl.cpp` | The real vpnserverctl and `vpn-server` (`--no-root --no-tun`) | Every admin command |
| `test_version.cpp` | `--version` of all four programs | The version from CMake, also as JSON from vpnctl. Refused together with other arguments |
| `test_netlink.cpp`, `test_nft.cpp`, `test_sysctl.cpp`, `test_tun.cpp` | `vpn_os` without root | Requests and replies, errors are readable, missing privileges are reported |
| `test_network_root.cpp`, `test_network_setup_root.cpp`, `test_server_network_setup_root.cpp` | The same and both NetworkSetups with the real kernel (label `root`, own network namespaces) | TUN, addresses, routes, sysctls, nftables, DNS on temporary files, undo |
| `test_privilege.cpp` | `os::drop_privileges` (skipped unless root) | After the drop: uid/gid not 0, `CapEff` exactly NET_ADMIN + NET_BIND_SERVICE |

## 2. Integration test (no root): client network thread vs server engine on loopback

`tests/integration/test_session_loopback.cpp` runs a `ServerEngine` with one worker on its own thread and client `NetEngine`s on the test's thread, in one process on 127.0.0.1:
- **tun0:** START_DATA gives the client one end of a `SOCK_SEQPACKET` pair, and the test holds the other end. `ITunDevice` sits one layer up, in the supervisor, so it isn't involved.
- **vpns0:** the worker also gets one end of a `SOCK_SEQPACKET` pair, so the test can check packets in both directions. One case uses `--no-tun` (EchoTun) instead.
- **UDP relay:** the client's UDP goes through a relay in the test. The relay reads the clear header of each datagram (tunnel or control, and the key_id), and it can drop or block datagrams. TCP goes straight to the server.
- **Timings:** `NetTimings` shortens the client's QUIET, DEAD and rekey probe interval. The server's test options (SRD/docs/07-test-server.md) are set in `EngineSetup`.

The test checks:
- Both sides report the same key exchange: X25519MLKEM768 when OpenSSL has it, X25519 with `post_quantum = off` on the server. A client with `required` never connects to that server.
- The handshake completes in protocol version 3 and WELCOME arrives, with the pushed DNS list when one is configured.
- Packets flow both ways over TCP, and over UDP through the relay.
- With `--no-tun`, a ping to the server's address gets its reply.
- An idle session stays up for 3 × `DEAD`, because the client's HEARTBEATs get PONGs. With `--drop-heartbeats`, the client reports CONNECTION_LOST after `DEAD`.
- With a rekey interval of 1 s, two rekeys happen while numbered packets flow both ways, and every packet arrives once and in order. The relay drops the UDP_PROBE sent right after the first REKEY_ACK, so the server must switch to the new key on data alone.
- `tunnel.udp_enabled` moves the data to UDP and back to TCP. With `--no-udp`, the session uses TCP, and turning UDP on is refused.
- When the relay blocks UDP, the client falls back to TCP and data keeps flowing.
- A second client with the same key replaces the first, and the first sees CLOSE NORMAL.
- STOP with CLOSE ends the server's session.
- A client key that isn't authorized ends with AUTH_FAILED.

## 2b. Install rules (`tests/install/check_install.cmake`, run by `ctest`, no root)

`install.layout` runs `cmake --install` into the build tree twice: once with `--prefix`, once with `DESTDIR` and prefix `/usr/local`. It checks that the programs, units, examples and the polkit rule arrived where `06` §3 says (the rule under the prefix with `--prefix`, in `/usr/share/polkit-1/rules.d` under `DESTDIR` for `/usr/local`, unchanged), that every `Exec` line of a unit points at `<prefix>/bin` and that the rest of the unit is the file in `config/` unchanged. Where `systemd-analyze` is installed, `systemd-analyze verify` must have nothing to say about the two units.

It changes nothing outside its scratch folder: every path in the install manifest must be inside it, and at the end, also after a failed install, it deletes the folder and puts back the build tree's `install_manifest.txt`, which a real `sudo cmake --install` wrote and the uninstall step reads. It checks that both worked. A run that was killed leaves the real manifest beside it as `install_manifest.txt.saved-by-install-check`, and the next run restores it first.

## 2c. The 100-client test (`tests/load/load_clients`, no root)

`load_clients` starts the real `vpn-server` (test mode `--no-root --no-tun`, `max_clients` set to the number of clients) and runs N clients against it from one thread. The clients speak the protocol with vpn_common's TLS, framing and packet codec, so no TUN device is needed. Client *i* connects from 127.0.0.(2 + *i*), so the per-address limit sees N addresses. `ctest` runs it with 20 clients and a 10 s soak (label `load`); the full run is 100 clients and 60 s. The checks:
- **Handshake limits (G13):** of 6 idle connections from one address, the 6th is closed before TLS. Of 20 from different addresses, 16 are taken and 4 are closed. When they are abandoned, the server's `pending` count returns to 0.
- **Logins:** every client logs in with protocol version 3, gets WELCOME with its own address, registers UDP and gets UDP_PROBE_PONG. `vpnserverctl sessions` lists N sessions, all on UDP.
- **`max_clients`:** client N + 1 is closed before TLS.
- **Soak:** every client pings the server's tunnel address through its session (EchoTun answers), and every ping is answered. Every client rekeys once, and the server's packets arrive under the new key. No session is lost.
- **Shutdown:** after `vpnserverctl shutdown`, every client gets CLOSE SHUTDOWN and the server exits with 0.

It also reports the login times, the ping round trips, and the server's memory and CPU from `/proc`. `12-performance.md` §2 has the results. The server dies with the tool (`PR_SET_PDEATHSIG`). SIGINT and SIGTERM stop it and delete its folder, and each run deletes the folders of earlier runs that were killed with SIGKILL.

## 2d. Old and new programs together (`tests/compat`, no root)

`tests/compat/run.sh <build> [<old build>]` checks that a program of this version works with one of an old release. `tests/compat/build_old.sh v0.5.0 <folder>` builds that release from its git tag. There are four pairs: new client with new server, new with old, old with new, and old with old, which shows whether a failure is about the pair at all. `ctest` runs only new with new (test `compat.versions`), or every pair with `-DVPN_OLD_BUILD=<folder>/build`.

Each pair gets its own real `vpn-server` (test mode `--no-root --no-tun`). Its user and bundle are made by that version's `vpnserverctl`, and imported by the client version's `vpnctl`. `compat_client` then runs the client's real network code (`NetEngine`), with a socket pair as tun0. The same source file is compiled into the old release's build, so the old client is that release's own code. The checks:
- Login with a bundle from the other version. Two new programs use protocol 3, every other pair protocol 2.
- Pings over TCP, over UDP after `udp_enabled = true`, and over TCP again after `false`.
- New programs report the best key exchange that the machine's OpenSSL has, also with v0.5.0 on the other side, which takes OpenSSL's defaults.
- An idle session stays up for longer than `DEAD`, so HEARTBEAT and UDP_PROBE are answered, and at least two UDP rekeys happen, after which data still flows.
- The client's CLOSE ends the server's session. A deleted user gets AUTH_FAILED, which the client treats as fatal.
- The server exits with 0, and no sanitizer reported anything.

`vpn-client` itself needs root, so its upgrade is tested in §3.

## 3. End to end (`tests/e2e/run.sh`, root, network namespaces)

1. Create netns `vpn-srv` and `vpn-cli`, joined by a veth pair: `10.99.0.1/24` (srv) and `10.99.0.2/24` (cli). Give `vpn-cli` a default route via 10.99.0.1.
2. Generate keys with `vpnctl keygen` and write a temporary client config (server 10.99.0.1, high ports such as 4443/45550, paths in a temp dir).
3. Start `vpn-server` (Debug build, config from `07` §2) in `vpn-srv`. Create the user with `vpnserverctl create_user alice` and install the bundle in `vpn-cli` with `vpnctl import`. Start `vpn-client` in `vpn-cli` and check that no fingerprint prompt appears, because known_hosts came from the bundle. Repeat once with a client set up by `vpnctl keygen` to test `vpnctl fingerprint accept`.
4. Check each of these:
   - `vpnctl status` reaches `state=RUNNING` within 10 s. After the pings it shows `rx_bytes` and `tx_bytes` above 0 and `since` as an ISO 8601 UTC time.
   - `ping -c 3 10.8.0.1` succeeds in `vpn-cli`.
   - With `ipv6_enabled = true` in the server's config: `ping -6 -c 3 fd00:8::1` succeeds. With `false`: `ip -6 route` shows the unreachable `::/1` and `8000::/1` routes.
   - `ip route` in `vpn-cli` shows the def1 routes and the server host route.
   - `vpnctl set tunnel.udp_enabled true` → `OK`, and `status` shows `transport=udp`. `ping` still works.
   - Kill the server and check `EVENT reconnect` appears, then restart it and check RUNNING again.
   - With `kill_switch = true`: while the server is down, traffic to 10.99.0.1:80 is blocked.
   - Send SIGTERM to the client: `ip route`, `/etc/resolv.conf` and `nft list ruleset` are identical to the snapshot taken before the start.
   - Crash recovery: `kill -9` the client and start it again. The state file is replayed and the routes are restored.
   - Change the host key on the server → the client exits 1 with `HOST KEY CHANGED`.
5. Delete the namespaces on exit (with a `trap`).

The client runs in its own mount namespace with a small private folder mounted over `/etc`, so the host's `/etc/resolv.conf` is never touched. Mounting only `resolv.conf` can't work: the client replaces the file with a rename, which fails on a mount point. The state folder is outside that mount, as on a host with a separate `/var`.

Both scripts raise `handshakes_per_ip` to 100, because they reconnect more often than the default allows. They share `tests/e2e/lib.sh`.

### Server end to end (`tests/e2e/run_server.sh`, root)

Namespaces: `vpn-srv` (server), `vpn-cli1` and `vpn-cli2` (two clients), and `vpn-net` ("internet": 10.98.0.1 with a UDP echo server that reports the source address it sees). `vpn-srv` routes to `vpn-net` through its egress veth.

- Both clients reach RUNNING. `vpnserverctl sessions` lists 2 rows with distinct tunnel IPs.
- `ping 10.98.0.1` from each client succeeds. The echo server in `vpn-net` sees the server's egress address as the source (NAT works).
- Client 1 pinging client 2's tunnel IP fails. Restart the server with `allow_client_to_client = true` and it succeeds.
- A spoofed packet from client 1 (raw socket, source = client 2's IP) never reaches `vpn-net`, and the server's dropped counter increases.
- Kill client 1 with `kill -9` and restart it within 5 min → same tunnel IP (lease).
- `vpnserverctl kick <pub>` → the client logs REVOKED and reconnects. `delete_user alice` → the client logs REVOKED and then fails authentication (exit 1).
- `ip_forward` and `nft list ruleset` in `vpn-srv` are identical before start and after `vpnserverctl shutdown`.
- `kill -9` the server, then `vpn-server --cleanup` → the forwarding values, the nft table and vpns0 are restored or removed.

### Upgrade end to end (`tests/e2e/run_compat.sh`, root)

`sudo tests/e2e/run_compat.sh <build> <old build>` uses the namespaces of `run.sh` and the old build of §2d. Keys, bundle and configs are made once, by the old programs:
- Old client and old server: RUNNING, data over UDP.
- The server is replaced by the new one: the old client reconnects by itself, with protocol 2.
- The client is replaced by the new one, with the same files: protocol 3, no fingerprint question.
- The server goes back to the old one: the new client reconnects by itself, with protocol 2.
- After each client's SIGTERM the routes, firewall and `resolv.conf` are as before, and every program exits with 0.

## 3b. Server image (`tests/docker/run.sh`, Docker)

`sudo tests/docker/run.sh <image> <build> [<old image>]` starts the image with the `docker run` options of `docs/docker.md` on a Docker network of its own, and connects `compat_client` (§2d) to the container's address. The server has its real TUN device and nftables rules here. The checks:
- The unpacked image takes at most 30 MB.
- Without `VPN_PUBLIC_ADDRESS`, or with a wrong one, the container ends with a message that says so.
- With an old image: that one starts on new volumes and makes a user, then it is killed. The new image starts on the same volumes, `vpnserver` has the same uid and gid, and the old bundle still logs in.
- `create_user`, `docker cp` and `rm` as in `docs/docker.md` §4; pings over TCP and UDP.
- The image's OpenSSL has ML-KEM, and a client with ML-KEM gets it.
- The server runs as `vpnserver`, users survive `docker restart`, and `docker stop` gives exit code 0.

`docker/collect-root.sh`, which picks the image's files, also fails the build when a library is missing or a program doesn't start with only these files.

## 4. Quality gates (every phase)

- The build has zero warnings with the flags in `CMakeLists.txt`, and `clang-tidy` is clean.
- `ctest` passes in a Debug build with ASan and UBSan.
- `valgrind --leak-check=full` shows no leaks for the unit tests (Release build, sanitizers off).
- Fuzz targets in `tests/fuzz` cover every parser of untrusted input. `fuzz_offload` covers the virtio-net header, the splitter and the coalescer: every segment it splits has right checksums, and whatever is joined splits back into the same segments.

## 5. Benchmarks and profiling (`tests/bench`, not run by `ctest`)

Built with `-DVPN_BENCH=ON` in a RelWithDebInfo build with frame pointers and no sanitizers. `tests/bench/README.md` has the commands.

- `bench_data_path` (no root): the real client and server data-path modules on one loop, joined by loopback UDP or TCP, with `SOCK_SEQPACKET` pairs as TUN devices. Modes `udp`, `tcp` and `crypto` (seal and open only). `--offload server|client|both` gives that side's TUN offloads: the packets are segments of one TCP flow, written as super-packets where the side has offloads. `--inner udp|udp-gso` makes them datagrams of one UDP flow, sent one by one or as super-packets. It reports packets per second and nanoseconds per packet. It is the input for `perf`, callgrind and `strace -c`.
- `netns_profile.sh` (root): `vpn-server` and `vpn-client` in two network namespaces, `iperf3` through the tunnel over UDP and TCP, and system-wide `perf`, kernel included. It reports throughput, the CPU each program used, and the hottest functions.
- `netns_link.sh` (root): the same two programs over a simulated link with delay, loss, a small router queue or a limit for UDP only, compared with kernel WireGuard.
- `real_link.py`: the UDP and the TCP tunnel between two real hosts in turns, and the same path without a VPN.

A change to the data path reports user-space instructions per packet before and after. Run 100 000 and 300 000 packets and divide the difference, which cancels out startup. Wall time is dominated by the kernel and is noisy.

## 6. Continuous integration and releases (GitHub Actions, `.github/workflows/`)

Every push to any branch and every pull request starts two workflows on GitHub's Ubuntu 24.04 runners, the oldest supported toolchain (g++ 13, clang 18). A newer push to the same branch cancels the older run.

A pull request always runs every job. A push runs only the jobs that its changes can affect: `.github/scripts/select-jobs.sh` has the rule for each path, and a path without a rule runs everything. The changes are counted from the newest commit in the branch's history whose push run was green, so a failed or cancelled run is never forgotten. Without such a commit every job runs. `test-select-jobs.sh` checks the rules, and CI runs it first. When a job starts to use other files, change its rule in the same commit.

| Workflow | Job | What it runs |
|---|---|---|
| `ci.yml` | `changes` | Tests the job selection and chooses the jobs (`fuzz.yml` has this job too) |
| | `test` (g++ and clang++) | Debug build with ASan and UBSan, warnings are errors; `ctest` without the `root` label (unit, integration, install, fuzz replay, short load test) |
| | `post-quantum` | The same with g++ in an Ubuntu 26.04 container, whose OpenSSL 3.5 has ML-KEM. The other jobs test the programs without it |
| | `root` | Debug build; `sudo ctest -L root`, then `sudo tests/e2e/run.sh` and `sudo tests/e2e/run_server.sh`. The runner has passwordless `sudo` and network namespaces. On failure the end-to-end logs are kept as an artifact |
| | `compat` | Builds v0.5.0 from its tag, then runs `tests/compat/run.sh` with every pair and `sudo tests/e2e/run_compat.sh` |
| | `tidy` | `cmake --build build --target tidy` with Ubuntu's clang-tidy |
| | `release-build` | Release build, warnings are errors, and `ctest` |
| | `docker` (amd64 and arm64) | Builds the server image and the one of v0.5.0 without pushing them, then runs `tests/docker/run.sh` (§3b). Each CPU has its own runner (`ubuntu-24.04`, `ubuntu-24.04-arm`), so nothing is emulated |
| `fuzz.yml` | `fuzz` | Each libFuzzer target for 60 s from its corpus (clang, ASan, UBSan), one target per CPU core at a time. A crash fails the job and keeps its input as an artifact |

Releases (`release.yml`) run only for a pushed tag `v<version>`, which must equal the `project(... VERSION ...)` in `CMakeLists.txt`. The job builds and tests that commit in Release, then publishes a GitHub Release with `useless-vpn-v<version>-ubuntu24.04-x86_64.tar.gz` (the `cmake --install` tree for the prefix `/usr/local`, with the polkit rule under `usr/share`) and its SHA-256 sum. After that, the server image is built for amd64 and arm64, each on a runner with that CPU, without any cache, so that it has the latest Ubuntu packages, and tested with `tests/docker/run.sh`. Each one is pushed without a tag. Only when both have passed does the job `publish-image` put them under one tag, `ghcr.io/nadav26740/useless-vpn` `<version>` and `latest`, so that `docker pull` takes the one for its CPU. The same images, saved with `docker save` as `useless-vpn-server-v<version>-docker-<arch>.tar.gz`, go on the GitHub Release with their SHA-256 sums.

ProVerif isn't installed on the runners, so its models run only on a developer machine. The quality gates of §4 still hold before each commit; CI checks them again.
