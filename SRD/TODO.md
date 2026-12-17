# TODO: C++20 rewrite

The rewrite runs in stages on the branch `cpp20`. A unit is done when its tests pass, the build has no warnings, `ctest` is green under ASan and UBSan, and `clang-tidy` is clean. The next stage starts only when the whole stage is merged and passes.

## Stage 0: foundation
- [x] CMake, test harness, `.clang-tidy`, base library, libuv wrappers, updated docs

## Stage 1: shared library and OS access
- [x] 1 Plumbing: `log`, `ini`, `bridge`, `state_file`
- [x] 2 Keys and bundles: `keyfile`, `bundle`, `vpnctl keygen` and `import`
- [x] 3 UDP packets: `buffer`, `framing`, `replay`, `keys`, `packet`
- [x] 4 Control protocols: `tun_config`, `control_msg`, `line_proto`, `line_server`
- [x] 5 TLS session: `tls_cert`, `tls_session`
- [x] 6 OS access: `tun`, `netlink`, `sysctl`, `nft`, `privilege`

## Stage 2: server and client parts
- [x] 7 Session registry: `session_registry`, `address_pool`, `rate_limiter`
- [x] 8 Server config and users: `server_settings`, `authorized`, `user_manager`
- [x] 9 Server data path: `tun_router`, `client_receiver`, `server_sender`, `udp_steering`, `handover`
- [x] 10 Client config: `settings`, `known_hosts`, `backoff`, `prompt`
- [x] 11 Network setup, client and server

## Stage 3: sessions, client engine, security
- [x] 12 Server sessions: `acceptor`, `server_session`, `session_control`, `sweeper`
- [x] 13 Client engine
- [x] 14 Fuzzing
- [x] 15 `SECURITY.md`, threat model, ProVerif login model, updated diagrams

## Stage 4: programs
- [x] 16 Server program and `vpnserverctl`
- [x] 17 Client program and `vpnctl`

## Stage 5: full tests
- [x] 18 Loopback test, no root
- [x] 19 End-to-end tests, systemd install rules. The end-to-end tests are done: `tests/e2e/run.sh` (62 checks) and `run_server.sh` (46 checks) passed as root on 2026-12-16 (kernel 7.0). `cmake --install` installs the units to `<prefix>/lib/systemd/system` with `ExecStart` under `<prefix>/bin`, and the example configs to `<prefix>/share/doc/useless-vpn`; `install.layout` checks it
- [x] 20 100-client test and `SRD/docs/12-performance.md`. `tests/load/load_clients` (no root): the handshake limits, 100 logins over UDP, `max_clients`, a 60 s soak with pings and a rekey on every session, shutdown. Measured on 2026-12-17 (`-O2`, no sanitizers, 2 workers): 100 sessions in 0.09 s, login p50 4.7 ms, about 110 KiB of server memory per session, 4.6% of a core for 2 000 packets/s; 249 clients pass too. `ctest` runs it with 20 clients

## Stage 6: Upgrading to post quantum cryptography
Changes decision I5, protocol §1 and §7, and threat-model item A8. The owner approves each unit before it starts.
- [ ] 21 Hybrid TLS: require `X25519MLKEM768` (no fallback), OpenSSL ≥ 3.5, check the negotiated group, ALPN `useless-vpn/3`, updated docs and ProVerif `login_fs.pv`
- [ ] 22 Hybrid UDP rekey (optional): X25519 + ML-KEM-768 in REKEY and REKEY_ACK, new KDF input, codec, fuzz corpus and `login_rekey.pv`
- [ ] 23 Post-quantum authentication (separate decision): ML-DSA host and client keys, key file, known_hosts, authorized_clients and fingerprint formats

## Stage 7: TUN offloads (IFF_VNET_HDR with GSO/GRO)
Today each packet costs one TUN `read` and one TUN `write`, and that kernel work is most of the time per packet (`tests/bench`). With offloads one call carries up to 64 KB. Nothing changes on the wire, so the server and the client can each have them alone. Server TCP first. The owner approves each unit before it starts.
- [x] 24 Design for server TCP: decision S18 in `01`, `09` §5, `11` §1, `10` (`tun_offload`)
- [x] 25 TUN with `IFF_VNET_HDR` and `TUNSETOFFLOAD` in `vpn_os`, virtio-net header in `vpn/offload.hpp`, fallback to plain queues
- [x] 26 Server GSO on read: split TCP super-packets into MTU-sized segments before sealing (checksums, IP ID, TCP sequence and flags)
- [x] 27 Server GRO on write: join the clients' consecutive TCP segments of one flow into one vpns0 write, with the fallback when the kernel refuses it
- [x] 28 `fuzz_offload`, unit tests, root test, `bench_data_path --offload`
- [x] 29 Before/after numbers from `netns_profile.sh` on a real vpns0 (root), 2 workers, MTU 1400, offloads off → on: UDP tunnel up 2563 → 3623 Mbit/s, down 2724 → 3409; TCP tunnel up 3255 → 6419, down 4301 → 6622. Server CPU per Gbit/s 20–47% lower. 64-byte UDP unchanged
- [x] 30 Client TCP offloads (decision C14, `03` §2–3, `04` §2, `05` §2): the read and write code moved to `vpn/os/tun_io.hpp` and is shared with the server, `tunnel.tun_offload`, engine and setup tests, `bench_data_path --offload server|client|both`, `CLIENT_TUN_OFFLOAD` in `netns_profile.sh`
- [x] 30b Before/after numbers for the client from `netns_profile.sh` (root), 2026-12-16, average of two alternating runs each, server TUN offloads and UDP GSO/GRO on, client TUN offloads off → on: UDP tunnel up 6414 → 10858 Mbit/s, down 3606 → 10745; TCP tunnel up 6616 → 9996, down 6162 → 10308. CPU per Gbit/s 34–55% lower on the client, 13–44% lower on the server. 64-byte UDP unchanged. TCP retransmits per GB about halved on the UDP tunnel, but up from about 7 to 147 on the TCP tunnel download (cause not looked into)
- [x] 31 UDP offloads (`TUN_F_USO4/6`, kernel 6.2+) on the server and the client (decisions C14, S18, `05` §2, `09` §5, `11` §1): `GsoSplitter` and `Coalescer` do TCP and UDP, kernels without them keep the TCP offloads, unit and fuzz tests, `bench_data_path --inner tcp|udp|udp-gso`
- [x] 31b Before/after numbers for the UDP offloads (root, kernel 7.0), 2026-12-16, average of two alternating runs each of `netns_profile.sh`, all other offloads on. 64-byte UDP upload: UDP tunnel 332 → 608 Mbit/s (loss 47% → 2%), TCP tunnel 348 → 608 (39% → 2%), both now limited by iperf3's sender; CPU per Gbit/s 52–54% lower on the server, 42–45% lower on the client. 64-byte download only +3%: iperf3 sends without `UDP_SEGMENT`, so the server still reads vpns0 one packet at a time; CPU per Gbit/s on the client 7% (UDP tunnel) and 20% (TCP tunnel) lower. TCP inside the tunnel unchanged within noise. `bench_data_path`, 92-byte packets: +52–63% sent one by one, +200–320% sent with `UDP_SEGMENT`. The root tests pass with UDP both ways through a real TUN device
- [x] 32 UDP GSO and GRO on the outer UDP sockets (decisions C12, C15, S19, `03` §3, `04`, `09` §5, `10`): `vpn/os/udp_io.hpp` shared by both, `udp_offload` settings, `bench_data_path --udp-offload`, `UDP_OFFLOAD` in `netns_profile.sh`. Bench, UDP tunnel with TUN offloads on both sides: up 3720 → 6650 Mbit/s, down 3530 → 6490; 64-byte packets 0.29 → 0.48 Mpps
- [x] 32b Before/after numbers from `netns_profile.sh` (root), TUN offloads on both sides, UDP offloads off → on: UDP tunnel up 3672 → 9721 Mbit/s, down 3854 → 9989; CPU per Gbit/s 53–64% lower on both sides; 64-byte UDP 217 → 318 Mbit/s delivered (loss 68% → 49%). TCP tunnel unchanged (9.0–10 Gbit/s). TCP retransmits on the UDP tunnel 5996 → 11629, fewer per byte

## Stage 8: more than 250 clients on one server (option B)
Today one server takes at most 253 clients: the subnet is fixed at /24 (decisions S1, S5, review R6), `session_id` keeps 8 bits for the slot (`02` §3), and the session and address tables are 256-slot arrays (`slots.hpp`). This stage lets one server use a larger subnet, for example a /22 for about 1000 clients. It changes decisions S1, S5 and R6 and the wire format, so the owner approves each unit before it starts. The other way to go past 250 clients, several servers on one host (configurable `vpns0` and NAT table names), stays open as an alternative.
- [ ] 33 Design: the subnet sizes allowed (proposed /16 to /24) and the new `max_clients` maximum; the new `session_id` layout (today `random 16 | worker 8 | slot 8`; for example `random 8 | worker 8 | slot 16`, or a 4-bit worker since `workers` is at most 16) and what the fewer random bits cost; TUN_CONFIG's `prefix_len`, which `02` §6.1 fixes at 24; the protocol version (ALPN `useless-vpn/3`, shared with unit 21 if both land together); memory per session at the new maximum (about 110 KiB each today, `12` §2). Updates `01`, `02`, `09`, `10`, `11` and `13` (G13)
- [ ] 34 Server tables: `SLOT_COUNT`, `SessionTable`, `AddressPool` and the leases sized from the subnet instead of fixed at 256; `subnet` accepts the new prefix lengths and `max_clients` the new maximum (`server_settings`); pinned `ip=` addresses checked against the larger subnet (`authorized`)
- [ ] 35 `session_id` and UDP steering: the new layout in `make_session_id` and `slot_of`, the worker byte offset (`proto::UDP_WORKER_BYTE`) and the `SO_ATTACH_REUSEPORT_CBPF` program in `udp_steering`, the fuzz corpus for the new layout
- [ ] 36 TUN_CONFIG and the client: encode and check the new `prefix_len` (`tun_config`), the client's tun0 address, subnet route and kill-switch rules with the pushed prefix (`network_setup`), and the server's vpns0 address and NAT rules with the configured one (`server_network_setup`, `nat_table`)
- [ ] 37 Tests: unit tests for every limit at the new maximum, the loopback test with a non-/24 subnet, `load_clients` with more than 250 clients from more source addresses (127.0.x.y), the e2e scripts with a /22, and the measurements in `12-performance.md`

## Deferred
- [ ] GUI: it will use the client control-socket protocol (`SRD/docs/04-config-and-control.md` §4)
