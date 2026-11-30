# TODO: implementation plan

Work through the phases in order. Each task lists where its spec lives and what "done" means. Tick a box only when its acceptance criteria pass and the quality gates in `docs/08-testing.md` §4 hold: zero warnings, and `ctest` green under ASan and UBSan.

The server core (phase 3) comes before the client, so the client can be tested against the real server from the start. The rest of the server comes in phase 10.

## Open items (need the owner's decision, don't guess)

- [ ] **O1, GUI:** deferred. It will use the client control-socket protocol (`docs/04-config-and-control.md` §4).

## Phase 0: skeleton and build

- [ ] Create the layout in `docs/06-build-and-conventions.md` §1: libraries `vpn_common` and `vpn_os`, and executables `vpn-client`, `vpn-server`, `vpnctl` and `vpnserverctl` with empty `main()`s. **Done when:** `cmake -S . -B build && cmake --build build` succeeds with zero warnings.
- [ ] Top-level and per-directory `CMakeLists.txt`, exactly as in `06` §3, including `VPN_TEST_MODE` in Debug. **Done when:** a missing dependency fails at configure time with a clear pkg-config message.
- [ ] `tests/test_main.h` harness, plus one passing sample test registered in CTest. **Done when:** `ctest` runs it.
- [ ] `vpn/error.h` with `vpn_err_t` and `VPN_StrError`.

## Phase 1: common library (`docs/02-protocol.md`)

- [ ] Logger (`LOG_`): thread safe, with levels, stderr and file sinks. **Test:** concurrent logging from 2 threads produces whole lines.
- [ ] BufferPool (`BUF_`), with headroom. **Test:** `test_buffer.c`.
- [ ] Crypto wrapper (`CRYPTO_`) and HKDF on top of HMAC-SHA256. **Test:** `test_hkdf.c` (RFC 5869 vectors), `test_crypto.c`.
- [ ] PacketHeader and PacketCodec (`PKT_`): §5 layout, nonce, AAD. **Test:** `test_packet.c`.
- [ ] ReplayWindow (`REPLAY_`), 2048 bits. **Test:** `test_replay.c`.
- [ ] SessionKeys (`KEYS_`): initial and rekey derivation (§4.6, §7), grace window, counter thresholds. **Test:** `test_keys.c`.
- [ ] Control messages (`CTRL_`): all 16 types (§6), with `TunConfig` (`TUNCFG_`) in all four feature combinations (§6.1). **Test:** `test_control_msg.c`.
- [ ] Handshake codec (`HS_`): ClientHello, ServerHello, HandshakeReject, H, signatures. **Test:** `test_handshake.c`.
- [ ] Framers (`FRAME_`): TCP u16 length and UDP session_id. **Test:** `test_framing.c`.
- [ ] INI parser and writer (`INI_`): line-preserving save (comments kept) and atomic write. **Test:** `test_ini.c`.
- [ ] Key files (`KEYFILE_`): base64 seed, permission check, known_hosts parsing, fingerprint. **Test:** `test_keyfile.c`.
- [ ] Line protocol helpers (`LINE_`): line reader with the 1024-byte limit, `OK`/`ERR`/`ROW`/`EVENT` formatting. **Test:** used by `test_ctlproto.c` and `test_admin_proto.c`.
- [ ] Bundle reader and writer (`BUNDLE_`, `docs/10` §5). **Test:** `test_bundle.c` (format part).

## Phase 2: vpnctl keygen

- [ ] `vpnctl keygen <out>` (`docs/04` §3, §5). **Done when:** it writes a 0600 seed file, prints `ed25519 <b64>`, and the printed key matches the one derived from the file.

## Phase 3: server core (`docs/09`, `docs/07`). Enough to test the client against it

- [ ] `vpn_os`: `LinuxTun` (`TUN_`) and the netlink link and address helpers (`NL_`).
- [ ] `server.conf` loading (`SSET_`) and authorized_clients loading (`AUTHZ_`, read-only for now). **Test:** `test_authorized.c` (parsing part).
- [ ] `ServerEngine` loop: TCP listener, UDP socket, vpns0 poll, `BufferPool`.
- [ ] `Acceptor` + `NonceCache` + `ServerHandshake`: handshake checks, ServerHello, CLIENT_AUTH verification, 10 s stage timeouts.
- [ ] `SessionTable` (all four indexes) and a simple `AddressPool` (lowest free IPv4 and IPv6 mapping, no pins or leases yet). **Test:** `test_session_table.c`.
- [ ] TUN_CONFIG sending, including the pushed DNS.
- [ ] `SessionControl`: heartbeat, rekey responder, settings rules (`02` §8), UDP register and probe, FALLBACK_NOTICE, CLOSE.
- [ ] Data path: `TunRouter`, `ClientReceiver` (anti-spoof, client-to-client policy), `ServerSender` (TCP and UDP, high-water drop).
- [ ] Test-mode flags (`docs/07` §1), including `--no-root` and `--no-tun`. A minimal `main` that runs the engine directly, without privilege drop or NAT. **Done when:** each flag's behaviour is visible in the debug log (`07` §3).

## Phase 4: client network thread (`docs/03` §3)

- [ ] `ITransport`, `TcpTransport` (connect timeout, framing) and `TransportManager`.
- [ ] `SessionEstablisher` state machine up to TUN_CONFIG, with every timeout from `02` §10.
- [ ] `Sender` (TCP path, high-water drop rule), `OutgoingModule`, `IncomingModule` (TCP path), `ControlModule` heartbeat.
- [ ] `NetEngine` with the STOP handling (CLOSE, `uv_close` on all handles, zeroize, STOPPED).
- [ ] Fake `ITunDevice` (socketpair) for tests. **Test:** `test_session_loopback.c`: handshake and data both ways over TCP with the server engine, plus heartbeats.

## Phase 5: client main thread

- [ ] `ThreadBridge` (rings + `uv_async_t`). **Test:** `test_bridge.c`.
- [ ] Settings registry and INI config store (`SET_`). **Test:** `test_settings.c`.
- [ ] `Supervisor` state machine (`client/uml/5-state.mermaid`): startup, connect, running, terminate.
- [ ] Signals via `uv_signal_t`. **Done when:** SIGINT during RUNNING leads to a clean exit 0.
- [ ] `KnownHostsStore` and the fingerprint prompts (TTY and control socket).
- [ ] `ControlServer` and the line protocol. **Test:** `test_ctlproto.c`.
- [ ] Privilege check (`05` §7).

## Phase 6: client OS integration (`docs/05-os-integration.md`)

- [ ] `NetlinkRouteManager`, built on `vpn_os` `NL_`: snapshot, server host route, def1 routes, IPv6 routed via tun0 or blocked with unreachable routes, restore.
- [ ] `ResolvConfDns` (file and symlink cases), using the effective DNS list (own setting, else pushed).
- [ ] `StateFile` and crash recovery at startup.
- [ ] `NetworkSetup` facade with setup order, `update_address` and teardown.
- [ ] `tests/e2e/run.sh`, the base scenario: server in test mode with `--no-root`, client set up with `vpnctl keygen` plus a hand-written authorized_clients line and `fingerprint accept`. **Done when:** "ping works", "IPv6 routed or blocked" and "routes identical after SIGTERM" pass.

## Phase 7: UDP transport

- [ ] `UdpTransport`, plus UDP_REGISTER and the probe at connect time.
- [ ] Runtime switch through the `tunnel.udp_enabled` setting, the fallback rules, and UDP probes on the heartbeat tick.
- [ ] `udp_silent_drop` behaviour. **Done when:** the loopback test covers the switch and the fallback (`--no-udp`), and the e2e UDP step passes.

## Phase 8: rekey

- [ ] Client REKEY initiator: timer plus counter threshold, switching and grace window. **Done when:** the loopback test runs with `rekey_interval_s` lowered to 1 s for 10 s with no packet loss beyond the grace window, and the e2e ping keeps going.

## Phase 9: client settings, reconnect, kill switch

- [ ] Full settings flow over the control socket (local, server-ACK, and invalid → `ERR invalid`, keep running), plus `vpnctl` commands and `watch`.
- [ ] Reconnect with `BackoffPolicy`, and the kill-switch keep or teardown behaviour.
- [ ] `NftKillSwitch`, built on `vpn_os` `NFT_`.
- [ ] Install `config/vpn-client.service` with a CMake `install()` rule.
- [ ] **Done when:** all of the client e2e checks in `docs/08` §3 pass, except the bundle steps (phase 10).

## Phase 10: server complete (`docs/09`, `docs/10`, `docs/11`)

- [ ] `AddressPool` complete: `ip=` pins, 5-minute leases, `Sweeper` (leases, nonce cache, rate counters). **Test:** `test_address_pool.c`.
- [ ] Same-key replacement, idle timeout (3 × heartbeat + 10 s), `RateLimiter` and `max_clients` / handshakes-in-progress limits. **Test:** `test_rate_limit.c`, plus the replacement case in `test_session_loopback.c`.
- [ ] `SysctlForwarding`, `NftNatTable` (NAT44 and NAT66, forward chain, warning about other drop-policy chains) and `ServerStateFile`, plus `vpn-server --cleanup`.
- [ ] `PrivilegeDropper` (`11` §4), and binding the admin socket and ports before the drop. **Test:** `test_privilege.c`.
- [ ] `ServerSupervisor` + `ServerBridge`: startup order (`09` §8), SET_AUTHORIZED, KICK, QUERY_*, STOP, termination.
- [ ] `AdminServer` and `vpnserverctl`: status, sessions, kick, reload, shutdown. **Test:** `test_admin_proto.c`.
- [ ] `UserManager`: create_user (bundle), delete_user, list_users, with comment-preserving authorized_clients saves. Plus `vpnctl import`. **Test:** `test_authorized.c`, `test_bundle.c`.
- [ ] Install `config/vpn-server.service` with a CMake `install()` rule.
- [ ] **Done when:** `tests/e2e/run_server.sh` passes every check in `docs/08` §3 (server), and the client e2e bundle steps pass.

## Phase 11: hardening

- [ ] valgrind-clean unit tests, and sanitizer-clean e2e runs for the client and the server.
- [ ] Fuzz targets for `FRAME_`, `HS_`, `CTRL_`, `BUNDLE_` and `LINE_` decoding (optional).
- [ ] Measure throughput with iperf3 through the tunnel in the e2e namespaces (TCP and UDP, 1 client and 10 clients), and record the numbers in `docs/12-performance.md`.
