# TODO: implementation plan

Work through the phases in order. Each task lists where its spec lives and what "done" means. Tick a box only when its acceptance criteria pass and the quality gates in `docs/08-testing.md` §4 hold: zero warnings, and `ctest` green under ASan and UBSan.

## Open items (need the owner's decision, don't guess)

- [ ] **O1, real server design:** only the minimal test server is specified (`docs/07-test-server.md`).
- [ ] **O2, GUI:** it'll use the control-socket protocol (`docs/04-config-and-control.md` §4). The GUI itself isn't designed.

## Phase 0: skeleton and build

- [ ] Create the layout in `docs/06-build-and-conventions.md` §1, with empty `main()`s for `vpn-client`, `vpnctl` and `vpn-test-server`. **Done when:** `cmake -S . -B build && cmake --build build` succeeds with zero warnings.
- [ ] Top-level and per-directory `CMakeLists.txt`, exactly as in `06` §3. **Done when:** a missing dependency fails at configure time with a clear pkg-config message.
- [ ] `tests/test_main.h` harness, plus one passing sample test registered in CTest. **Done when:** `ctest` runs it.
- [ ] `vpn/error.h` with `vpn_err_t` and `VPN_StrError`.

## Phase 1: common module (`docs/02-protocol.md`)

- [ ] Logger (`LOG_`): thread safe, with levels, stderr and file sinks. **Test:** concurrent logging from 2 threads produces whole lines.
- [ ] BufferPool (`BUF_`), with headroom. **Test:** `test_buffer.c`.
- [ ] Crypto wrapper (`CRYPTO_`) and HKDF on top of HMAC-SHA256. **Test:** `test_hkdf.c` (RFC 5869 vectors), `test_crypto.c`.
- [ ] PacketHeader and PacketCodec (`PKT_`): §5 layout, nonce, AAD. **Test:** `test_packet.c`.
- [ ] ReplayWindow (`REPLAY_`), 2048 bits. **Test:** `test_replay.c`.
- [ ] SessionKeys (`KEYS_`): initial and rekey derivation (§4.6, §7), grace window, counter thresholds. **Test:** `test_keys.c`.
- [ ] Control messages (`CTRL_`): all 16 types (§6). **Test:** `test_control_msg.c`.
- [ ] Handshake codec (`HS_`): ClientHello, ServerHello, HandshakeReject, H, signatures. **Test:** `test_handshake.c`.
- [ ] Framers (`FRAME_`): TCP u16 length and UDP session_id. **Test:** `test_framing.c`.
- [ ] INI parser and writer (`INI_`): line-preserving save (comments kept) and atomic write. **Test:** `test_ini.c`.
- [ ] Key files (`KEYFILE_`): base64 seed, permission check, known_hosts and authorized_clients parsing, fingerprint. **Test:** `test_keyfile.c`.

## Phase 2: vpnctl keygen

- [ ] `vpnctl keygen <out>` (`docs/04` §3, §5). **Done when:** it writes a 0600 seed file, prints `ed25519 <b64>`, and the printed key matches the one derived from the file.

## Phase 3: minimal test server (`docs/07-test-server.md`)

- [ ] Listener, handshake (version, skew, nonce cache, signature), CLIENT_AUTH check, TUN_CONFIG.
- [ ] Control handling: heartbeat, rekey responder, settings rules, UDP register and probe, CLOSE.
- [ ] `vpnsrv0` TUN plus data forwarding, on both TCP and UDP.
- [ ] Test flags: `--no-udp`, `--reject-setting`, `--drop-heartbeats`, `--skew`, `--tun-ip6`/`--client-ip6`. **Done when:** each flag's behaviour is visible in the server's info log.

## Phase 4: client network thread (`docs/03` §3)

- [ ] `ITransport`, `TcpTransport` (connect timeout, framing) and `TransportManager`.
- [ ] `SessionEstablisher` state machine up to TUN_CONFIG, with every timeout from `02` §10.
- [ ] `Sender` (TCP path, high-water drop rule), `OutgoingModule`, `IncomingModule` (TCP path), `ControlModule` heartbeat.
- [ ] `NetEngine` with the STOP handling (CLOSE, `uv_close` on all handles, zeroize, STOPPED).
- [ ] Fake `ITunDevice` (socketpair) for tests. **Test:** `test_session_loopback.c`: handshake and data both ways over TCP, plus heartbeats.

## Phase 5: client main thread

- [ ] `ThreadBridge` (rings + `uv_async_t`). **Test:** `test_bridge.c`.
- [ ] Settings registry and INI config store (`SET_`). **Test:** `test_settings.c`.
- [ ] `Supervisor` state machine (`client/uml/5-state.mermaid`): startup, connect, running, terminate.
- [ ] Signals via `uv_signal_t`. **Done when:** SIGINT during RUNNING leads to a clean exit 0.
- [ ] `KnownHostsStore` and the fingerprint prompts (TTY and control socket).
- [ ] `ControlServer` and the line protocol. **Test:** `test_ctlproto.c`.
- [ ] Privilege check (`05` §7).

## Phase 6: OS integration (`docs/05-os-integration.md`)

- [ ] `LinuxTun` (create, IPv4 and optional IPv6 address, MTU, up, update_address).
- [ ] `NetlinkRouteManager`: snapshot, server host route, def1 routes, IPv6 routed via tun0 or blocked with unreachable routes, restore.
- [ ] `ResolvConfDns`, covering both the file and symlink cases.
- [ ] `StateFile` and crash recovery at startup.
- [ ] `NetworkSetup` facade with setup order and teardown. **Done when:** the e2e steps "ping works" and "routes identical after SIGTERM" pass.
- [ ] `tests/e2e/run.sh`, the base scenario (`docs/08` §3, steps 1–4, first three checks).

## Phase 7: UDP transport

- [ ] `UdpTransport`, plus UDP_REGISTER and the probe at connect time.
- [ ] Runtime switch through the `tunnel.udp_enabled` setting, the fallback rules, and UDP probes on the heartbeat tick.
- [ ] `udp_silent_drop` behaviour. **Done when:** the loopback test covers the switch and the fallback, and the e2e UDP step passes.

## Phase 8: rekey

- [ ] Client REKEY initiator: timer plus counter threshold, switching and grace window. **Done when:** the loopback test runs with `rekey_interval_s` lowered to 1 s for 10 s with no packet loss beyond the grace window, and the e2e ping keeps going.

## Phase 9: settings, reconnect, kill switch

- [ ] Full settings flow over the control socket (local, server-ACK, and invalid → `ERR invalid`, keep running), plus `vpnctl` commands and `watch`.
- [ ] Reconnect with `BackoffPolicy`, and the kill-switch keep or teardown behaviour.
- [ ] `NftKillSwitch` (libnftnl).
- [ ] Install `config/vpn-client.service` (already provided) with a CMake `install()` rule.
- [ ] **Done when:** all of the e2e checks in `docs/08` §3 pass.

## Phase 10: hardening

- [ ] valgrind-clean unit tests, and a sanitizer-clean e2e run.
- [ ] Fuzz targets for `FRAME_`, `HS_` and `CTRL_` decoding (optional).
- [ ] Measure throughput with iperf3 through the tunnel in the e2e namespaces, and record the TCP and UDP numbers in `docs/09-performance.md`.
