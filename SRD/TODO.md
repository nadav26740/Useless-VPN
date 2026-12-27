# TODO: C++20 rewrite

The rewrite ran in stages on the branch `cpp20`, which is merged; new work goes on a branch from `main`. A unit is done when its tests pass, the build has no warnings, `ctest` is green under ASan and UBSan, and `clang-tidy` is clean. The next stage starts only when the whole stage is merged and passes.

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
Version negotiation first (units 42–45), so that this and later changes don't lock out old programs. Then the lean server image (46), which brings OpenSSL 3.5, then post-quantum TLS (21). Released as 0.9.6. Decisions P17–P20 and S20. The owner approves each unit before it starts.
- [x] 42 Design: `01`, `02` (§4.1, §4.6, §4.7, §6), `04`, `10`, `13`
- [x] 43 HELLO and WELCOME codec with the field format, reserved values and `UNSUPPORTED`: unit tests, fuzz target and corpus
- [x] 44 Protocol version 3 in the client and the server next to version 2: ALPN `/3` and `/2`, session start, unknown messages, `protocol` and version in `status` and `sessions`, the login flow in `03`, `08`, `09` and the diagrams, ProVerif `login.pv`
- [x] 45 Compatibility tests: the new client with a real v0.5.0 server, a v0.5.0 client with the new server, new with new; in CI
- [x] 46 Lean server image: Ubuntu 26.04 build, `scratch` + busybox runtime, the same uid, volumes and commands as today. `docs/docker.md`, `docker/release-image.sh`, `ci.yml` starts the image, connects a client, restarts it on a v0.5.0 volume and checks the size (at most 30 MB), `release.yml`
- [x] 21 Post-quantum TLS: `post_quantum = optional | required | off` on both sides, `X25519MLKEM768` with X25519 as fallback, ML-KEM found at startup (OpenSSL 3.0 stays the minimum), `key_exchange` in `status` and `sessions`, tests of every pair of modes with and without ML-KEM, ProVerif `login_pq.pv`, example configs, `README.md` and `SECURITY.md`
- [ ] 22 (later, owner 2026-12-22) Hybrid UDP rekey: rekey method 2 of `02` §4.6, X25519 + ML-KEM-768 in REKEY and REKEY_ACK, new KDF input, codec, fuzz corpus and `login_rekey.pv`
- [ ] 23 (later, owner 2026-12-22, needs its own design) Post-quantum authentication: ML-DSA host and client keys, key file, known_hosts, authorized_clients and fingerprint formats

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

## Stage 8: throughput on real links
The namespace benchmarks have no delay and no loss. On a real link (client at home, server in Docker on EC2, 2026-12-17) the UDP tunnel was far slower than the TCP tunnel.
- [x] 33 Hotfix (branch `HOTFIX/low-traffic-UDP`): 4 MiB send and receive buffers on the tunnel's UDP sockets, `os::set_udp_buffers` (`SO_*BUFFORCE`, falls back to `SO_*BUF`). With the default 208 KB the client dropped bursts (`ss -uanm` showed `d111`, `UdpRcvbufErrors` rising) and the tunnelled TCP fell to about 4.5 Mbit/s download, TCP tunnel 700–750. With the fix on the client only: about 120 Mbit/s, `d0`. The server gets the buffers once its image is rebuilt with the fix
- [x] 34 Find why the UDP tunnel download stays near 120 Mbit/s against 700 for TCP. Already ruled out: socket buffer drops on either side after 33, drops on the EC2 host's interfaces. To check next:
    - packet loss on the path: the server's `tx_packets` (`vpnserverctl status`) against the client's `rx_packets` over one test
    - `dropped=` in `vpnserverctl status`: `HandoverQueue` (256 slots) drops when a worker that doesn't own the session reads the packet from vpns0, and `deliver_handover` flushes after every packet; try `workers = 1`
    - bursts: with UDP GSO the server sends up to 64 KB at EC2 line rate, which a slower hop may drop, while TCP is paced; try `udp_offload = false`, then pacing
    - server CPU on the instance type during the test
    - measured in turns on another, slower link (2026-12-23, `12` §3): no large gap there, UDP tunnel 96 Mbit/s against 103 for TCP.
    - cause (2026-12-26, `12` §3): groups of small packets going up, here TCP's acknowledgements, stall a Wi-Fi link for about 0.1 s. Not the server's bursts, as first thought. Fix: spaced acknowledgements in the client (`tunnel.ack_spacing`, decision C18). Measured there: about 400 Mbit/s against 63 before, TCP tunnel about 430. A rate limit for each client on the server was tried too, made no difference and was removed. Nothing got slower against `main` (`12` §3)
    - note: inside the container, `ss -uanm` needs `-a` (or `'sport = :52550'`), the UDP sockets aren't connected
- [x] 35 Document the 4 MiB UDP socket buffers in `03` §3 and `09` §1
- [x] 36 `cli.vpnctl_offline` (`usage_errors_exit_2`) fails while a `vpn-client` runs on the same machine: `vpnctl status` reaches its control socket and exits 0. Point the test at a socket path that can't exist
- [ ] 49 A client that starts while another one is still shutting down can fail with `tun0 read error` (seen once, 2026-12-26, not reproduced yet). The likely cause: `Supervisor` closes the control socket, which is what keeps a second client out, before `close_network()` undoes the network setup. The new client then sees the state file, recovers from a "crash" and makes its tun0 while the old one is still removing its own. Hold the lock until the network is undone, and test two clients that overlap

## Stage 9: core changes for the GUI
The desktop GUI ([Useless-VPN-GUI](https://github.com/nadav26740/Useless-VPN-GUI)) needs these. The owner approved them on 2026-12-18; their full description is in that repo's `SRD/docs/05-core-changes.md`. Branch `feat/gui-cli-support`. Numbered after stage 8 on the branch `HOTFIX/low-traffic-UDP`.
- [x] 37 CC5: `status` adds `rx_bytes`, `tx_bytes` (IP bytes inside the tunnel) and `since` (ISO 8601 UTC of the last entry into RUNNING, or `none`), at the end of the reply (`03` §2, `04` §4)
- [x] 38 CC7: `vpnctl --format=json` (one flat JSON object per answer, event or error on stdout) and `vpnctl get` without a key (decision C16, `04` §5): `vpn/json.hpp` in `vpn_common`, `cli::Connection` for one `get` per key over one connection
- [x] 39 CC2: polkit rule `config/50-useless-vpn.rules`: `vpnusers` members start `/usr/local/bin/vpn-client -c /etc/vpnclient/client.conf [-v]` through pkexec without a password (decision C17, threat model R13). `cmake --install` puts it in `/usr/share/polkit-1/rules.d` for the prefixes `/usr` and `/usr/local`, under the prefix otherwise; `install.layout` checks both. Not tried against a running polkitd yet (needs root and a desktop session)
- [x] 40 Security fix found while doing 39: `logging.file` was runtime-mutable, and the root client opens it with `O_CREAT | O_APPEND`, so with `paths.control_socket_group` any group member could make root append to any file (and `set` saved it to `client.conf`, so it came back after a restart). It is now restart-only (`04` §2, threat model R11), with tests in `test_settings` and `test_supervisor`. The GUI's Settings tab must show it read-only

## Stage 10: CI and releases
- [x] 41 GitHub Actions (`08` §6): `ci.yml` (g++ and clang Debug builds and tests, root and end-to-end tests, clang-tidy, Release build, Docker image build), `fuzz.yml` (60 s per libFuzzer target) on every push and pull request; `release.yml` on a `v*` tag (GitHub Release with the binaries tarball, server image to ghcr.io). Done once every job has passed on GitHub once. Clang found two `-Werror` problems in test code that g++ misses; fixed. On GitHub, clang-tidy 18 and g++ 13 found two more (a clang 18 analyzer false positive on a captured structured binding in `LineServer::broadcast`, a g++ 13 `-Warray-bounds` false positive in `test_echo_tun.cpp`); fixed. 2026-12-18: every job of `ci.yml` and `fuzz.yml` passed on `3b13da9` (root and end-to-end tests included). `release.yml` ran for the first time with `v0.5.0`
- [x] 47 Server image for ARM64 too (`08` §6): `release.yml` builds and tests amd64 and arm64 on their own runners and publishes both under one tag, `ci.yml` tests both. Done once the arm64 job of `ci.yml` has passed on GitHub; `publish-image` runs first at the next `v*` tag
- [x] 48 A push runs only the CI jobs that its changes can affect, a pull request all of them (`08` §6): `.github/scripts/select-jobs.sh` and its test. Done once a push on GitHub has skipped jobs as expected
- [ ] 51 (before 50; owner 2026-12-27) Replace `libnftables` with the system's `nft` command, run as a separate process: `libnftables` is mostly GPL-2 only, which is generally considered incompatible with this project's and OpenSSL's Apache-2.0 in one program, linked statically or dynamically
  - Only `os/src/nft.cpp` calls the library; keep the interface of `nft.hpp`. Send the rules to `nft -f -` on stdin, return its stderr as the error. Start it without a shell, from fixed system paths (never the caller's `PATH`), with a clean environment, no inherited descriptors and a time limit
  - If `nft` is missing or fails, the kill switch and the server's NAT fail with a clear error, never silently stay off. Test it: missing, failing and hanging `nft`, and the root tests as before
  - Drop `libnftables` from CMake, CI, `release.yml` and the install docs, and add the `nftables` package as a run-time need. Put `nft` with its libraries in the server's Docker image, with their licence texts and source offer
  - Change decision I6 in `01`, the matching text in `05`, `06`, `11` and the diagrams, and the dependency lists in `CLAUDE.md`, `README.md` and `CONTRIBUTING.md`, in the same commit
- [ ] 50 Portable client package (after 51): one `tar.gz` per CPU (x86_64, arm64) with `vpn-client`, `vpnctl`, the example config, the systemd unit, the polkit rule and an install/uninstall script, for any systemd distribution with glibc 2.34 or later and OpenSSL 3. Today's tarball fits Ubuntu 24.04 only.
  - Build on an old base (glibc 2.34, for example AlmaLinux 9 with a newer g++). Link libuv, libmnl and libstdc++ statically. The normal build keeps using the system libraries
  - OpenSSL stays shared (`libssl.so.3`, `libcrypto.so.3`), so its security fixes come from the user's package manager (owner, 2026-12-27). Check that the programs need no OpenSSL symbol newer than 3.0. Post-quantum login then works only where the system has OpenSSL 3.5; elsewhere `optional` falls back to X25519
  - The install script checks for OpenSSL 3 and `nft` and names the missing package; it doesn't install packages itself
  - Ship the licence texts of the static libraries, and what the LGPL asks for libmnl (its source, and how to rebuild the program with another version)
  - Say in `docs/install.md` and the threat model which libraries get fixes from the system and which only from a new release
  - `release.yml` builds, tests and publishes it with its SHA-256 sum. Test in clean containers (Ubuntu 22.04 and 26.04, Debian 12, Fedora, AlmaLinux 9): both programs start, a real login and tunnel work, install and uninstall leave nothing behind except the user's config and keys
  - Add the decision to `01` and update `06` and `08` in the same commit

## GUI (separate repo)
- [ ] The desktop GUI is built in its own repo, [Useless-VPN-GUI](https://github.com/nadav26740/Useless-VPN-GUI), with its own plan in its `SRD/TODO.md`. It runs `vpn-client` through `pkexec` (unit 39) and talks to it only through `vpnctl --format=json` (unit 38). Core changes it needs come here as units, approved by the owner first
