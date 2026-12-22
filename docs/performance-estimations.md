# Performance: useless-vpn compared with WireGuard and OpenVPN

For a single connection that moves a lot of data, useless-vpn is now in WireGuard's range and far ahead of classic OpenVPN. For very small packets, uploads now reach the low end of kernel WireGuard's estimated range, and downloads are still below it.

For many clients at once, see [`SRD/docs/12-performance.md`](../SRD/docs/12-performance.md): 100 clients on one server use about 110 KiB of server memory each and log in within a few milliseconds.

These are numbers from one machine with no real network in between. On a real internet link the UDP tunnel is much slower so far: see [A real internet link](#a-real-internet-link).

Only useless-vpn's numbers are measured. The WireGuard and OpenVPN numbers are estimated ranges from published benchmarks on similar modern x86 machines; they were **not** measured on the same machine.

## Large transfers: one TCP connection through the tunnel

```
useless-vpn, UDP tunnel (measured)     ██████████████████████████████████████████████████  10.7 Gbit/s
useless-vpn, TCP tunnel (measured)     ████████████████████████████████████████████████    10.2 Gbit/s
wireguard-go with GSO/GRO (est. 7–13)  ███████████████████████████████████████████████     10.0 Gbit/s
WireGuard, kernel (est. 6–10)          ██████████████████████████████████████               8.0 Gbit/s
OpenVPN 2.6 with DCO (est. 3–8)        ██████████████████████████                           5.5 Gbit/s
OpenVPN, user space (est. 0.8–1.5)     █████                                                1.1 Gbit/s
```

The bars for the estimates show the middle of each range. The measured bars are the average of upload and download.

| VPN | Throughput | CPU per Gbit/s |
|---|---|---|
| **useless-vpn, UDP tunnel** (measured) | **9.9–11.1 Gbit/s** | about 9% of a core on each side |
| **useless-vpn, TCP tunnel** (measured) | **9.8–10.6 Gbit/s** | about 9–10% of a core on each side |
| WireGuard in the kernel | 6–10 Gbit/s | about 10–20% of a core, spread over several cores |
| wireguard-go with GSO/GRO (Tailscale's version) | 7–13 Gbit/s | similar to useless-vpn |
| OpenVPN 2.6 with DCO (encryption in the kernel) | 3–8 Gbit/s | lower than user space |
| OpenVPN in user space | 0.8–1.5 Gbit/s | about 70–100% of a core |

## Small packets: 64 bytes, which shows the cost per packet

| VPN | Packets per second delivered |
|---|---|
| useless-vpn, UDP tunnel, upload (measured) | about 1.2 million (608 Mbit/s, 2% lost) |
| useless-vpn, TCP tunnel, upload (measured) | about 1.2 million (608 Mbit/s, 2% lost) |
| useless-vpn, UDP tunnel, download (measured) | about 0.64 million (327 Mbit/s, 23% lost) |
| useless-vpn, TCP tunnel, download (measured) | about 0.90 million (462 Mbit/s, 0.4% lost) |
| WireGuard in the kernel | 1–2 million |
| OpenVPN with DCO | 0.5–1 million |
| OpenVPN in user space | 0.1–0.3 million |

The uploads are limited by `iperf3`, which couldn't send more than about 1.2 million packets per second here, so the tunnel's own limit may be higher.

## useless-vpn's measured numbers

Measured on 2026-12-16 with `tests/bench/netns_profile.sh`, average of two runs:

- `vpn-server` and `vpn-client` on one laptop, in two network namespaces joined by a veth pair.
- MTU 1400, 2 server workers, `iperf3` for 10 seconds per test, one flow.
- Linux 7.0, with TCP and UDP offloads on both TUN devices (`tun_offload`) and UDP GSO/GRO on both sides (`udp_offload`).

| Test | Throughput | vpn-server CPU | vpn-client CPU |
|---|---|---|---|
| UDP tunnel, upload | 10318 Mbit/s | 97.0% | 95.6% |
| UDP tunnel, download | 10988 Mbit/s | 98.4% | 98.3% |
| UDP tunnel, 64-byte UDP upload | 608 Mbit/s (2.1% lost) | 84.3% | 99.9% |
| UDP tunnel, 64-byte UDP download | 327 Mbit/s (23.4% lost) | 158.6% | 94.7% |
| TCP tunnel, upload | 10055 Mbit/s | 99.6% | 93.8% |
| TCP tunnel, download | 10417 Mbit/s | 99.5% | 97.5% |
| TCP tunnel, 64-byte UDP upload | 608 Mbit/s (2.2% lost) | 85.8% | 100.0% |
| TCP tunnel, 64-byte UDP download | 462 Mbit/s (0.4% lost) | 99.9% | 82.9% |

CPU is the share of one core, so two busy server workers can pass 100%. "UDP tunnel" and "TCP tunnel" mean the transport between client and server; the traffic inside is iperf3 TCP, or UDP for the 64-byte tests.

### What the offloads changed

UDP GSO/GRO on the tunnel's own UDP sockets (`udp_offload`), measured on 2026-12-14:

| Test | Off | On |
|---|---|---|
| UDP tunnel, upload | 3672 Mbit/s | 9721 Mbit/s |
| UDP tunnel, download | 3854 Mbit/s | 9989 Mbit/s |
| UDP tunnel, 64-byte UDP upload | 217 Mbit/s (68% lost) | 318 Mbit/s (49% lost) |
| CPU per Gbit/s, large transfers | 20–27% of a core | 9.5–9.8% of a core |

UDP offloads on the TUN devices (part of `tun_offload`), measured on 2026-12-16 against the version without them:

| Test | Before | After |
|---|---|---|
| UDP tunnel, 64-byte UDP upload | 332 Mbit/s (47% lost) | 608 Mbit/s (2% lost) |
| UDP tunnel, 64-byte UDP download | 319 Mbit/s (29% lost) | 327 Mbit/s (23% lost) |
| TCP tunnel, 64-byte UDP upload | 348 Mbit/s (39% lost) | 608 Mbit/s (2% lost) |
| TCP tunnel, 64-byte UDP download | 447 Mbit/s (2% lost) | 462 Mbit/s (0.4% lost) |

TCP inside the tunnel didn't change beyond noise.

## A real internet link

Measured on 2026-12-17 with a client at home and the server in Docker on AWS EC2, download through the tunnel:

| Tunnel | Throughput |
|---|---|
| TCP | about 700–750 Mbit/s |
| UDP | about 120 Mbit/s. It was about 4.5 Mbit/s before the client got 4 MiB socket buffers (in 0.9.6, not in 0.5.0) |

Why UDP stays behind isn't known yet; the open work is unit 34 in [`SRD/TODO.md`](../SRD/TODO.md).

## Newer versions

The tables above were measured before version 0.5.0. On 2026-12-22 the data path of 0.9.6 was compared with 0.5.0 using `bench_data_path` and the 100-client test: every result was within 0.5%, and the server used the same CPU per packet. The namespace tests above weren't repeated.

## How to read this

- **The comparison is rough.** The WireGuard and OpenVPN ranges come from other machines. In useless-vpn's large transfers both processes used nearly a full core, so the CPU is the likely limit here, and a faster or slower machine would give different numbers.
- **The remaining gap is the cost per packet.** WireGuard runs entirely in the kernel, so it never copies packets between the kernel and a program. useless-vpn still does, though in batches: up to 64 KB per system call with the offloads. That's why the gap shows only with small packets, and mostly in downloads: `iperf3` sends its datagrams one by one, so the server still reads them from its TUN device one by one. Programs that send datagrams in batches (`UDP_SEGMENT`, as some QUIC software does) should gain more.
- **One connection uses one core.** Each useless-vpn session runs on one worker thread, and both processes are near 100% CPU in the large transfers. Kernel WireGuard spreads one connection's encryption over all cores, so it scales further on bigger machines.
- **Speed isn't everything.** WireGuard and OpenVPN have years of security review and run on many platforms. useless-vpn is Linux-only and hasn't been reviewed.

## Reproducing the measurements

Needs root, `iperf3` and `perf`, and a build with frame pointers:

```sh
cmake -S . -B build-prof -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS=-fno-omit-frame-pointer
cmake --build build-prof -j
sudo tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof
sudo UDP_OFFLOAD=false tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof-no-udp
```

Each run writes `summary.txt` with the throughput and CPU of each test. See `tests/bench/README.md` for the other switches. The UDP offloads on the TUN devices have no switch of their own: the "before" numbers come from a build of commit `4b92455`.

To replace the estimates with real numbers, WireGuard and OpenVPN would have to run through the same namespaces and `iperf3` tests. `netns_profile.sh` can't do that yet.
