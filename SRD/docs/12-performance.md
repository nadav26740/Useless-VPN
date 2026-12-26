# 12 Performance

What the server and the data path were measured to do, how, and on what. The test plan is `08` (§2c for the 100-client test, §5 for the benchmarks). `docs/performance-estimations.md` is the user-facing summary, with rough comparisons to WireGuard and OpenVPN.

## 1. Machine and builds

All numbers below come from one laptop:

- Intel Core i5-13420H (4 performance and 4 efficiency cores, 12 threads), Linux 7.0.
- Server and clients on the same machine. Nothing crossed a real network.

The 100-client test needs the server's test mode (`--no-root --no-tun`, `07`), which only Debug builds have. For its numbers the server and the load tool were built as Debug with the sanitizers off and `-O2`, which keeps the test mode and is optimized like a Release build:

```sh
cmake -S . -B build-load -DCMAKE_BUILD_TYPE=Debug -DVPN_SANITIZERS=OFF -DCMAKE_CXX_FLAGS_DEBUG="-O2 -g"
cmake --build build-load -j --target load_clients
```

The data-path numbers (§3) come from a RelWithDebInfo build with frame pointers (`tests/bench/README.md`).

## 2. 100 clients on one server

Measured on 2026-12-17 with `tests/load/load_clients` (`08` §2c), 2 server workers unless noted. Every client logs in over TLS, switches to UDP, pings the server's tunnel address through its session (EchoTun answers) and rekeys once during the soak.

| Run | Logins | Login time p50 / p99 | Ping RTT p50 / p99 / max | Server memory | Server CPU in the soak |
|---|---|---|---|---|---|
| 100 clients, 10 pings/s each, 60 s | 100 in 0.09 s, none refused | 4.7 / 15.4 ms | 0.39 / 1.09 / 10.9 ms | 17.4 MiB idle, 28.1 MiB loaded: 110 KiB per session | 4.6% of a core, 1 992 packets/s |
| 100 clients, 100 pings/s each, 30 s | 100 in 0.07 s, none refused | 3.7 / 15.1 ms | 1.25 / 2.56 / 13.4 ms | 28.4 MiB loaded: 113 KiB per session | 22.8% of a core, 18 920 packets/s |
| 249 clients, 10 pings/s each, 30 s | 249 in 0.18 s, none refused | 3.7 / 17.2 ms | 0.59 / 1.51 / 16.6 ms | 43.5 MiB loaded: 107 KiB per session | 8.9% of a core, 4 973 packets/s |

In all three runs every check passed: every client got its own address, `vpnserverctl sessions` listed them all on UDP, the next client was refused at `max_clients`, every ping was answered, no session was lost, every rekey was confirmed by the server, and `vpnserverctl shutdown` sent CLOSE SHUTDOWN to every client and exited with 0. The limits of G13 held as configured: 5 handshakes per source address, 16 in progress.

How to read this:

- **Memory per session is about 110 KiB.** Most of it is the TLS connection and the per-session buffers. 250 sessions, the maximum, fit in under 50 MiB.
- **Logins are cheap.** The load tool logs in 8 clients at a time, below the limit of 16 handshakes in progress, so no login was refused. A login takes a few milliseconds; the p99 is set by the clients waiting their turn.
- **Small packets at a low rate cost 12–23 µs of server CPU each.** That is the cost of waking up for one packet at a time. In a large transfer the server handles batches, and the cost per packet is far lower (§3).
- **The ping RTT is mostly the load tool.** It runs every client in one thread with a 1 ms poll timeout, so it adds up to about a millisecond. The server's own share is small.
- **The tool, not the server, limits the ping rate.** At 100 pings/s per client it reached about 95 per second.

`ctest` runs a short version (20 clients, 10 s) on every build. In the Debug build with ASan it passes with the same results, but the memory and CPU figures are several times higher, so don't use them as measurements.

## 3. Data path

Measured with `tests/bench/netns_profile.sh`: `vpn-server` and `vpn-client` in two network namespaces, `iperf3` through the tunnel, MTU 1400, 2 server workers, one flow, average of two runs. `docs/performance-estimations.md` has the full table, and `TODO.md` units 29–32b the before/after numbers of each optimization.

| Test (2026-12-16, all offloads on) | Throughput | vpn-server CPU | vpn-client CPU |
|---|---|---|---|
| UDP tunnel, upload | 10 318 Mbit/s | 97% | 96% |
| UDP tunnel, download | 10 988 Mbit/s | 98% | 98% |
| TCP tunnel, upload | 10 055 Mbit/s | 100% | 94% |
| TCP tunnel, download | 10 417 Mbit/s | 100% | 98% |
| UDP tunnel, 64-byte UDP upload | 608 Mbit/s, 2.1% lost | 84% | 100% |
| UDP tunnel, 64-byte UDP download | 327 Mbit/s, 23.4% lost | 159% | 95% |

What the optimizations changed (TODO units 29–32b):

- TUN offloads on the server (29): UDP tunnel up 2 563 → 3 623 Mbit/s, TCP tunnel up 3 255 → 6 419.
- TUN offloads on the client (30b): UDP tunnel up 6 414 → 10 858 Mbit/s, down 3 606 → 10 745.
- UDP offloads on the TUN devices (31b): 64-byte UDP upload 332 → 608 Mbit/s, loss 47% → 2%.
- UDP GSO and GRO on the tunnel's sockets (32b): UDP tunnel up 3 672 → 9 721 Mbit/s, CPU per Gbit/s 53–64% lower.

**Version 0.9.6 against 0.5.0** (2026-12-22, `bench_data_path` and `load_clients`, builds of the same kind, alternating runs on one performance core): data over UDP and TCP within 0.5%, server CPU per packet the same. A login takes 3.85 ms at the median with X25519MLKEM768 and 3.10 ms with `post_quantum = off`. 0.5.0 took X25519MLKEM768 too when OpenSSL 3.5 was there, so its logins were as long. `netns_profile.sh` wasn't repeated.

**A real link** (2026-12-17, client at home, server in Docker on EC2, download): TCP tunnel 700–750 Mbit/s, UDP tunnel about 120 Mbit/s with 4 MiB socket buffers on the client only, and about 4.5 Mbit/s with the kernel's default. `TODO.md` stage 8 has what is ruled out and what to check next.

**A slower link, measured in turns** (2026-12-23, `real_link.py`, a client on another network, nominally 200 Mbit/s and about 150 in practice, the same EC2 server, client build of 2026-12-18, server version not checked, download, 5 s per test). This link is itself the limit, so it can't show the gap above:

| Median, Mbit/s | UDP tunnel | TCP tunnel | TCP without a VPN |
|---|---|---|---|
| CUBIC, 5 rounds | 96 | 103 | 114 |
| BBR, 3 rounds | 112 | 72 | 96 |

- With CUBIC the UDP tunnel reached 86 % of plain TCP, and 94 % of the TCP tunnel (median of the rounds). The larger headers explain about 4 % of the first. The rounds differ a lot: 55 to 107 % of plain TCP.
- Plain UDP received 100 Mbit/s of 100 sent, and never more than 185 of 200 to 700 sent. Evenly spread datagrams got 9 to 24 % more through than bursts of 64 at the same rate, one run each.
- The counters of the EC2 instance for exceeded allowances didn't move, and port 443 wasn't much faster than 5201 (129 against 94 to 109).

**The home link again: Wi-Fi and small packets** (2026-12-26, one laptop with an RTL8852BE card on 5 GHz Wi-Fi, one home router, about 650 Mbit/s to the internet, the same EC2 server, download, 3 to 4 s per test, median of 3 unless noted). Here the gap shows: UDP tunnel 63 Mbit/s, TCP tunnel 448. Steady UDP at 500 Mbit/s came through the same UDP tunnel with 0.03 % loss, so neither the path's rate nor our code was the limit.

The cause is a group of small packets going **up**. During a slow download, pings to the router stopped for about 125 ms, every 150 ms or so. The same happened without the VPN, with 90-byte UDP datagrams from the laptop to the router, always 750 per second:

| Sent as | Stalls in 2 s, two runs |
|---|---|
| 32 at once | 13, 14 |
| 12 at once | 14, 14 |
| groups of 8, 0.1 ms apart | 12, 12 |
| groups of 8, 1 ms apart | 0, 0 |
| groups of 4, 0.3 ms apart | 0, 0 |
| one by one, 0.1 ms apart | 0, 0 |

It didn't matter whether they went out with GSO, and Wi-Fi power saving made no difference. Whether the card or the router stalls isn't known, and neither is how common this is: only this pair was tested, and not by cable. TCP's acknowledgements are such packets. Spacing them on tun0 with `tc ... fq` gave:

| Acknowledgements | UDP tunnel, Mbit/s |
|---|---|
| as they come | 83 |
| about 5 per 0.5 ms and connection | 195 |
| 1 to 2 per 0.4 ms and connection | 392 |

The server was limited to 450 Mbit/s in these three, by a pacing of its UDP packets that was tried first and has been removed since. The client now spaces them itself (C18). Measured on the same link the same evening, UDP and TCP in turns, average and range in Mbit/s:

| Download | UDP tunnel | TCP tunnel |
|---|---|---|
| 1 connection, server limited to 450 (9 runs each) | 400 (364–428) | 425 (349–487) |
| 1 connection, no limit (6 runs each) | 407 (305–496) | 440 (351–489) |
| 8 connections, server limited to 450 (4 runs each) | 376 (334–419) | 337 (252–413) |
| 8 connections, no limit (2 runs each) | 510 (455–565) | 427 (337–518) |

- The limit made no difference for one connection, with the client's fix or without it (92 Mbit/s without). That's why the server doesn't pace.
- One more download over UDP, outside these rounds, reached only 214 Mbit/s. Pings to the router still took 0.1 to 0.5 s at worst in some runs, over both tunnels, though the long ones were rarer than before.
- Uploads are limited by the link: 77 to 94 Mbit/s over UDP, 59 to 94 over TCP.
- A few `iperf3` runs ended with `Connection reset by peer`. That's `iperf3`, not the tunnel: its server closes its listening port after every test and opens a new one, and resets a client that connects in between. The same happened over the TCP tunnel and on loopback without a VPN (3 of 150 runs). Wait a second or two between runs.

**The branch of unit 34 against `main` (0.9.6)** (2026-12-26, builds of the same kind, in turns): `bench_data_path` within 0.5 % in 12 combinations of UDP and TCP, up and down, packet size and offloads (median of 5). 100 clients: server CPU per packet 12.5 against 12.2 us, less than the spread between runs, ping and memory the same. `netns_profile.sh`, average of two runs of 5 s, Mbit/s:

| Test | `main` | Branch |
|---|---|---|
| UDP tunnel, TCP up / down | 11 379 / 11 665 | 11 518 / 11 568 |
| UDP tunnel, 64-byte UDP up / down | 618 / 399 | 620 / 395 |
| TCP tunnel, TCP up / down | 10 254 / 10 549 | 10 099 / 10 553 |
| TCP tunnel, 64-byte UDP up / down | 624 / 468 | 627 / 408 |

The last number is an average of 466 and 350. In the slow run one worker read the packets from vpns0 and handed them to the session's worker (`HandoverQueue` in the profile), which costs 23 % loss and more CPU. The kernel's choice of the vpns0 queue decides that, and all 64-byte downloads over the UDP tunnel had it, on `main` too. `netns_link.sh`: 916 Mbit/s for both on a clean link. With 0.1 % loss 206 against 225 (UDP tunnel) and 13 against 17 (TCP tunnel), within the spread.

**Simulated links** (2026-12-23, `netns_link.sh`, 1 Gbit/s, 30 ms round trip, median of 3, download in Mbit/s):

| Link | UDP tunnel | TCP tunnel | WireGuard |
|---|---|---|---|
| clean | 916 | 916 | 915 |
| 0.1 % random loss | 290 | 13 | 15 |
| router queue of 100 packets | 914 | 32 | 30 |
| UDP limited to 120 Mbit/s | 26 | 916 | 31 |

Delay alone doesn't slow the UDP tunnel. Why it does so much better than WireGuard with loss and with a small queue isn't understood, so don't read it as an advantage yet.

## 4. Limits

- **One session uses one core.** A session lives on one worker, and a single large transfer keeps that worker near 100% (§3). More workers help with more clients, not with one fast client.
- **Small packets cost the most.** Each packet that isn't batched costs a system call on each side. Downloads of small datagrams are the weakest case (§3).
- **Not measured:** many clients each moving a lot of data at once, more than one client on a real network with loss and delay (§3 has one short test), and full tunnel throughput on ARM64.

## 5. Reproducing

```sh
# 100 clients (no root), after building build-load as in §1:
build-load/tests/load_clients                                   # 100 clients, 10 pings/s, 60 s
build-load/tests/load_clients --clients 100 --soak 30 --pings 100
build-load/tests/load_clients --clients 249 --soak 30

# Data path (root), see tests/bench/README.md:
sudo tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof
```

`tests/load/README.md` lists the load tool's options.
