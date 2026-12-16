# Performance: useless-vpn compared with WireGuard and OpenVPN

For a single connection that moves a lot of data, useless-vpn is now in WireGuard's range and far ahead of classic OpenVPN. For very small packets, kernel WireGuard is still about 2 to 3 times faster.

Only useless-vpn's numbers are measured. The WireGuard and OpenVPN numbers are estimated ranges from published benchmarks on similar modern x86 machines; they were **not** measured on the same machine.

## Large transfers: one TCP connection through the tunnel

```
useless-vpn, UDP tunnel (measured)     ██████████████████████████████████████████████████   9.9 Gbit/s
useless-vpn, TCP tunnel (measured)     ████████████████████████████████████████████████     9.5 Gbit/s
wireguard-go with GSO/GRO (est. 7–13)  ██████████████████████████████████████████████████  10.0 Gbit/s
WireGuard, kernel (est. 6–10)          ████████████████████████████████████████             8.0 Gbit/s
OpenVPN 2.6 with DCO (est. 3–8)        ████████████████████████████                         5.5 Gbit/s
OpenVPN, user space (est. 0.8–1.5)     ██████                                               1.1 Gbit/s
```

The bars for the estimates show the middle of each range.

| VPN | Throughput | CPU per Gbit/s |
|---|---|---|
| **useless-vpn, UDP tunnel** (measured) | **9.7–10.0 Gbit/s** | about 10% of a core on each side |
| **useless-vpn, TCP tunnel** (measured) | **9.0–9.9 Gbit/s** | about 10–11% of a core on each side |
| WireGuard in the kernel | 6–10 Gbit/s | about 10–20% of a core, spread over several cores |
| wireguard-go with GSO/GRO (Tailscale's version) | 7–13 Gbit/s | similar to useless-vpn |
| OpenVPN 2.6 with DCO (encryption in the kernel) | 3–8 Gbit/s | lower than user space |
| OpenVPN in user space | 0.8–1.5 Gbit/s | about 70–100% of a core |

## Small packets: 64 bytes, which shows the cost per packet

| VPN | Packets per second delivered |
|---|---|
| useless-vpn, UDP tunnel (measured) | about 0.62 million (318 Mbit/s, 49% lost) |
| useless-vpn, TCP tunnel (measured) | about 0.70 million (356 Mbit/s, 38% lost) |
| WireGuard in the kernel | 1–2 million |
| OpenVPN with DCO | 0.5–1 million |
| OpenVPN in user space | 0.1–0.3 million |

## useless-vpn's measured numbers

Measured on 2026-12-14 with `tests/bench/netns_profile.sh`:

- `vpn-server` and `vpn-client` on one laptop, in two network namespaces joined by a veth pair.
- MTU 1400, 2 server workers, `iperf3` for 10 seconds per test, one flow.
- TUN offloads on both sides (`tun_offload`) and UDP GSO/GRO on both sides (`udp_offload`).

| Test | Throughput | vpn-server CPU | vpn-client CPU |
|---|---|---|---|
| UDP tunnel, upload | 9721 Mbit/s | 95.4% | 93.9% |
| UDP tunnel, download | 9989 Mbit/s | 95.6% | 94.9% |
| UDP tunnel, 64-byte UDP | 318 Mbit/s (48.5% lost) | 100.0% | 99.8% |
| TCP tunnel, upload | 9030 Mbit/s | 99.2% | 92.0% |
| TCP tunnel, download | 9919 Mbit/s | 99.2% | 96.5% |
| TCP tunnel, 64-byte UDP | 356 Mbit/s (37.8% lost) | 100.7% | 98.2% |

CPU is the share of one core. "UDP tunnel" and "TCP tunnel" mean the transport between client and server; the traffic inside is iperf3 TCP, or UDP for the 64-byte tests.

### What the offloads changed

| Test | Without UDP offloads | With UDP offloads |
|---|---|---|
| UDP tunnel, upload | 3672 Mbit/s | 9721 Mbit/s |
| UDP tunnel, download | 3854 Mbit/s | 9989 Mbit/s |
| UDP tunnel, 64-byte UDP | 217 Mbit/s (68% lost) | 318 Mbit/s (49% lost) |
| CPU per Gbit/s | 20–27% of a core | 9.5–9.8% of a core |

## How to read this

- **The comparison is rough.** The WireGuard and OpenVPN ranges come from other machines. In useless-vpn's runs both processes used nearly a full core, so the CPU is the likely limit here, and a faster or slower machine would give different numbers.
- **The remaining gap is the cost per packet.** WireGuard runs entirely in the kernel, so it never copies packets between the kernel and a program. useless-vpn still does, though in batches: up to 64 KB per system call with the offloads. That's why the gap shows only with small packets.
- **One connection uses one core.** Each useless-vpn session runs on one worker thread, and both processes are near 100% CPU in every test. Kernel WireGuard spreads one connection's encryption over all cores, so it scales further on bigger machines.
- **Speed isn't everything.** WireGuard and OpenVPN have years of security review and run on many platforms. useless-vpn is Linux-only and hasn't been reviewed.

## Reproducing the measurements

Needs root, `iperf3` and `perf`, and a build with frame pointers:

```sh
cmake -S . -B build-prof -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS=-fno-omit-frame-pointer
cmake --build build-prof -j
sudo tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof-udp
sudo UDP_OFFLOAD=false tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof-no-udp
```

Each run writes `summary.txt` with the throughput and CPU of each test. See `tests/bench/README.md` for the other switches.

To replace the estimates with real numbers, WireGuard and OpenVPN would have to run through the same namespaces and `iperf3` tests. `netns_profile.sh` can't do that yet.
