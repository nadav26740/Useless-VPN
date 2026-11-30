# 08 Testing

## 1. Unit tests (`tests/unit`, run by `ctest`, no root)

Each file is one executable using `tests/test_main.h`. That header provides `TEST(name)`, `ASSERT_TRUE`, `ASSERT_EQ_INT`, `ASSERT_MEM_EQ` and a `main` that runs every registered test and returns non-zero on failure.

| Test file | Covers | Must include |
|---|---|---|
| `test_hkdf.c` | HKDF-SHA256 | RFC 5869 test cases 1–3 |
| `test_crypto.c` | Wrapper round trips | AEAD seal/open, tamper with each of header, ciphertext and tag → open fails; sign/verify; reject an all-zero X25519 output |
| `test_packet.c` | Header encode/decode, PacketCodec | 18-byte layout big-endian, nonce = 4 zero bytes + counter, reserved flag bits → reject |
| `test_replay.c` | ReplayWindow | In order, duplicate, out of order within 2048, too old, large jump, update only on success |
| `test_keys.c` | SessionKeys | Counter increments, rekey derivation, old key accepted only during the grace window, threshold flags |
| `test_control_msg.c` | Every control message type | Encode/decode round trip, TUN_CONFIG in all four feature combinations (10, 27, 10+1+4n, 27+1+4n bytes), wrong payload_len → error, unknown type → error |
| `test_handshake.c` | HandshakeCodec + derivation | Sizes 75/171/3, H computed over the right bytes, client and server derive identical keys, a bad signature fails |
| `test_framing.c` | TcpFramer, UdpFramer | A frame split byte by byte, two frames in one read, len 0 and len > 4096 → error, session_id prefix |
| `test_buffer.c` | BufferPool | Exhaustion returns NULL, release/acquire reuse, headroom respected |
| `test_ini.c` | INI parser and writer | Comments, trimming, booleans, duplicates, unknown keys. Saving a changed value keeps every comment and blank line byte-identical, keeps the trailing comment on the changed line, appends missing keys and sections |
| `test_settings.c` | Registry | Ranges, the `runtime_mutable` and `requires_server_ack` flags for every key in `04` §2 |
| `test_keyfile.c` | Key files | base64 seed load, permission check (0600 required), known_hosts parse, fingerprint format `SHA256:` |
| `test_backoff.c` | BackoffPolicy | 1, 2, 4 … 60, 60, then reset |
| `test_ctlproto.c` | Control-socket line parser | Every command in `04` §4, overlong line, bad command |
| `test_bridge.c` | ThreadBridge and ServerBridge | Commands and events cross threads in order (two threads, two loops) |
| `test_bundle.c` | Bundle writer and reader | Round trip, marker order, unknown header, `vpnctl import` writes 0600 key, replaces the known_hosts line, refuses to overwrite client.conf without `--force` |
| `test_authorized.c` | authorized_clients | Names (rule, unique), keys unique, `ip=` pin inside subnet / not server / unique, comment-preserving save, add and remove |
| `test_address_pool.c` | AddressPool | Order pin → lease → lowest free; pinned addresses never given to others; lease expiry after 5 min; IPv6 host mapping (10.8.0.23 → fd00:8::17); exhaustion |
| `test_session_table.c` | SessionTable | Lookups by id, key, IPv4, IPv6; replace-on-same-key; removal clears every index |
| `test_rate_limit.c` | RateLimiter, NonceCache | 6th handshake from one IP in 10 s refused, window slides; nonce seen twice within 30 s refused, pruning |
| `test_admin_proto.c` | Admin line protocol | Every command in `10` §6, `OK count=` + `ROW` framing, bad command |
| `test_privilege.c` | PrivilegeDropper (skipped unless root) | After the drop: uid/gid not 0, `CapEff` exactly NET_ADMIN + NET_BIND_SERVICE |

## 2. Integration test (no root): client network thread vs server engine on loopback

`tests/unit/test_session_loopback.c` starts a `ServerEngine` (test mode, `--no-tun` behaviour) and a client `NetEngine` in one process on 127.0.0.1. The client gets a fake `ITunDevice` backed by a socketpair. The test checks:
- The handshake completes and TUN_CONFIG arrives.
- A packet written to the fake TUN on one side comes out of the other side.
- HEARTBEAT and PONG are exchanged on a short interval.
- A rekey happens when the interval is set to 1 s, and traffic keeps flowing.
- The UDP switch works, and fallback happens with `--no-udp`.
- A second client with the same key replaces the first, and the first sees CLOSE SHUTDOWN.
- TUN_CONFIG carries the pushed DNS list when configured.

This works because tun0 sits behind `ITunDevice` and the server's side is behind the same interface.

## 3. End to end (`tests/e2e/run.sh`, root, network namespaces)

1. Create netns `vpn-srv` and `vpn-cli`, joined by a veth pair: `10.99.0.1/24` (srv) and `10.99.0.2/24` (cli). Give `vpn-cli` a default route via 10.99.0.1.
2. Generate keys with `vpnctl keygen` and write a temporary client config (server 10.99.0.1, high ports such as 4443/45550, paths in a temp dir).
3. Start `vpn-server` (Debug build, config from `07` §2) in `vpn-srv`. Create the user with `vpnserverctl create_user alice` and install the bundle in `vpn-cli` with `vpnctl import`. Start `vpn-client` in `vpn-cli` and check that no fingerprint prompt appears, because known_hosts came from the bundle. Repeat once with a client set up by `vpnctl keygen` to test `vpnctl fingerprint accept`.
4. Check each of these:
   - `vpnctl status` reaches `state=RUNNING` within 10 s.
   - `ping -c 3 10.8.0.1` succeeds in `vpn-cli`.
   - With the server started with `--tun-ip6`/`--client-ip6`: `ping -6 -c 3 fd00:8::1` succeeds. Without them: `ip -6 route` shows the unreachable `::/1` and `8000::/1` routes.
   - `ip route` in `vpn-cli` shows the def1 routes and the server host route.
   - `vpnctl set tunnel.udp_enabled true` → `OK`, and `status` shows `transport=udp`. `ping` still works.
   - Kill the server and check `EVENT reconnect` appears, then restart it and check RUNNING again.
   - With `kill_switch = true`: while the server is down, traffic to 10.99.0.1:80 is blocked.
   - Send SIGTERM to the client: `ip route`, `/etc/resolv.conf` (inside the netns, via `ip netns exec` with a bind-mounted resolv.conf) and `nft list ruleset` are identical to the snapshot taken before the start.
   - Crash recovery: `kill -9` the client and start it again. The state file is replayed and the routes are restored.
   - Run the server with `--skew 30` → the client exits 1 with a clock-skew log line.
   - Change the host key on the server → the client exits 1 with `HOST KEY CHANGED`.
5. Delete the namespaces on exit (with a `trap`).

### Server end to end (`tests/e2e/run_server.sh`, root)

Namespaces: `vpn-srv` (server), `vpn-cli1` and `vpn-cli2` (two clients), and `vpn-net` ("internet": 10.98.0.1 with a simple HTTP or ICMP target). `vpn-srv` routes to `vpn-net` through its egress veth.

- Both clients reach RUNNING. `vpnserverctl sessions` lists 2 rows with distinct tunnel IPs.
- `ping 10.98.0.1` from each client succeeds. Inside `vpn-net`, a capture shows the source as the server's egress address (NAT works).
- Client 1 pinging client 2's tunnel IP fails. Restart the server with `allow_client_to_client = true` and it succeeds.
- A spoofed packet from client 1 (raw socket, source = client 2's IP) never reaches `vpn-net`, and the server's dropped counter increases.
- Kill client 1 with `kill -9` and restart it within 5 min → same tunnel IP (lease).
- `vpnserverctl kick <pub>` → the client logs REVOKED and reconnects. `delete_user alice` → the client logs REVOKED and then fails authentication (exit 1).
- `ip_forward` and `nft list ruleset` in `vpn-srv` are identical before start and after `vpnserverctl shutdown`.
- `kill -9` the server, then `vpn-server --cleanup` → the forwarding values, the nft table and vpns0 are restored or removed.

## 4. Quality gates (every phase)

- The build has zero warnings with the flags in `06` §3.
- `ctest` passes in a Debug build with ASan and UBSan.
- `valgrind --leak-check=full` shows no leaks for the unit tests (Release build, sanitizers off).
- Optional (phase 10): a libFuzzer target for `FRAME_`, `HS_` and `CTRL_` decoding.
