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
| `test_control_msg.c` | Every control message type | Encode/decode round trip, TUN_CONFIG with and without IPv6 (10 B and 27 B), wrong payload_len → error, unknown type → error |
| `test_handshake.c` | HandshakeCodec + derivation | Sizes 75/171/3, H computed over the right bytes, client and server derive identical keys, a bad signature fails |
| `test_framing.c` | TcpFramer, UdpFramer | A frame split byte by byte, two frames in one read, len 0 and len > 4096 → error, session_id prefix |
| `test_buffer.c` | BufferPool | Exhaustion returns NULL, release/acquire reuse, headroom respected |
| `test_ini.c` | INI parser and writer | Comments, trimming, booleans, duplicates, unknown keys. Saving a changed value keeps every comment and blank line byte-identical, keeps the trailing comment on the changed line, appends missing keys and sections |
| `test_settings.c` | Registry | Ranges, the `runtime_mutable` and `requires_server_ack` flags for every key in `04` §2 |
| `test_keyfile.c` | Key files | base64 seed load, permission check (0600 required), known_hosts parse, fingerprint format `SHA256:` |
| `test_backoff.c` | BackoffPolicy | 1, 2, 4 … 60, 60, then reset |
| `test_ctlproto.c` | Control-socket line parser | Every command in `04` §4, overlong line, bad command |
| `test_bridge.c` | ThreadBridge | Commands and events cross threads in order (two threads, two loops) |

## 2. Integration test (no root): client network thread vs test server on loopback

`tests/unit/test_session_loopback.c` starts `vpn-test-server` logic and a `NetEngine` in one process on 127.0.0.1, both with **no TUN** (a fake `ITunDevice` backed by a socketpair), and checks:
- The handshake completes and TUN_CONFIG arrives.
- A packet written to the fake TUN on one side comes out of the other side.
- HEARTBEAT and PONG are exchanged on a short interval.
- A rekey happens when the interval is set to 1 s, and traffic keeps flowing.
- The UDP switch works, and fallback happens with `--no-udp`.

This works because tun0 sits behind `ITunDevice` and the server's side is behind the same interface.

## 3. End to end (`tests/e2e/run.sh`, root, network namespaces)

1. Create netns `vpn-srv` and `vpn-cli`, joined by a veth pair: `10.99.0.1/24` (srv) and `10.99.0.2/24` (cli). Give `vpn-cli` a default route via 10.99.0.1.
2. Generate keys with `vpnctl keygen` and write a temporary client config (server 10.99.0.1, high ports such as 4443/45550, paths in a temp dir).
3. Start `vpn-test-server` in `vpn-srv`, and `vpn-client` in `vpn-cli`. Accept the fingerprint with `vpnctl fingerprint accept`, and check that the next run doesn't ask again.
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
   - Run the test server with `--skew 30` → the client exits 1 with a clock-skew log line.
   - Change the host key on the server → the client exits 1 with `HOST KEY CHANGED`.
5. Delete the namespaces on exit (with a `trap`).

## 4. Quality gates (every phase)

- The build has zero warnings with the flags in `06` §3.
- `ctest` passes in a Debug build with ASan and UBSan.
- `valgrind --leak-check=full` shows no leaks for the unit tests (Release build, sanitizers off).
- Optional (phase 10): a libFuzzer target for `FRAME_`, `HS_` and `CTRL_` decoding.
