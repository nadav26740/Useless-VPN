# Benchmarks

Tools for measuring and profiling the data path. They aren't run by `ctest`.

Build them in a separate build with optimisation, debug info and frame pointers, and without sanitizers:

```sh
cmake -S . -B build-prof -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS=-fno-omit-frame-pointer -DVPN_BENCH=ON -DVPN_BUILD_TESTS=OFF
cmake --build build-prof -j
```

## `bench_data_path` (no root)

It runs the real client modules (`OutgoingModule`, `Sender`, `UdpTransport` or `TcpTransport`, `IncomingModule`) and the real server modules (`ClientReceiver`, `TunRouter`, `ServerSender`) on one libuv loop. They talk over loopback UDP or TCP. Each TUN device is a `SOCK_SEQPACKET` pair. The benchmark writes IP packets into one end and counts what comes out of the other.

```sh
build-prof/tests/bench/bench_data_path --mode udp|tcp|crypto --dir up|down|both \
                                       --size 1400 --count 200000 --burst 32 \
                                       [--offload none|server|client|both] [--udp-offload 0|1] \
                                       [--inner tcp|udp|udp-gso]
```

`crypto` measures sealing and opening only. `--offload server|client|both` (`1` means both) gives the server's vpns0, the client's tun0 or both offloads (`vpn/offload.hpp`): the packets are segments of one TCP flow, a side with offloads writes one super-packet of `--burst` segments, and segments are joined before they are written to a TUN with offloads. Counts stay in segments. `--inner udp` sends datagrams of one UDP flow one by one instead, as most programs do, and `--inner udp-gso` sends them as super-packets, as QUIC does with `UDP_SEGMENT`. `--udp-offload 1` gives both UDP sockets GSO and GRO (`vpn/os/udp_io.hpp`). The output gives packets per second and nanoseconds per packet.

This CPU has performance and efficiency cores, so pin the run to one core with `taskset -c 2`. Ways to profile it:

```sh
# Where the time goes. Kernel symbols need root or kernel.kptr_restrict=0.
perf record -e cpu_core/cycles/ -g --call-graph dwarf taskset -c 2 build-prof/tests/bench/bench_data_path ...
# User-space instructions per packet: run 100000 and 300000 packets and divide the difference.
perf stat -e cpu_core/instructions/u taskset -c 2 build-prof/tests/bench/bench_data_path ...
# Exact call counts per function.
valgrind --tool=callgrind build-prof/tests/bench/bench_data_path --count 20000
# System calls per packet.
strace -c build-prof/tests/bench/bench_data_path --count 100000
```

## `netns_profile.sh` (root)

It runs `vpn-server` and `vpn-client` in two network namespaces joined by a veth pair, and sends iperf3 traffic through the tunnel over UDP and over TCP. `perf` records the whole system, kernel included, during each test. The host's network isn't changed. It needs `iperf3` and `perf`.

```sh
sudo tests/bench/netns_profile.sh build-prof /tmp/uvpn-profile
# TUN offloads: TUN_OFFLOAD=false turns them off on both sides; SERVER_TUN_OFFLOAD and
# CLIENT_TUN_OFFLOAD set one side each. UDP_OFFLOAD=false turns off UDP GSO/GRO on the sockets.
sudo TUN_OFFLOAD=false tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof-off
sudo UDP_OFFLOAD=false tests/bench/netns_profile.sh build-prof /tmp/uvpn-prof-no-udp
```

For each test it writes the throughput and the CPU that `vpn-server` and `vpn-client` used to `summary.txt`. It also writes the hottest functions of both processes to `<test>.top.txt`.

## `real_link.py` (no root)

It measures a running tunnel between two real hosts with iperf3, over UDP and over TCP in turns, and shows the median of the runs. For each run it also shows the packets that got lost on the way (`path_loss`, with `--server-status`), the drops that each side counted, and the client's CPU. The path loss is a little off when something else uses the tunnel.

```sh
# On the server: iperf3 on the tunnel address, so the internet can't reach it. With the Docker image
# that address is in the container's network, which nsenter enters:
iperf3 -s -B 10.8.0.1
sudo nsenter -t "$(sudo docker inspect -f '{{.State.Pid}}' vpn-server)" -n iperf3 -s -B 10.8.0.1
# On the client. sudo only if the client's control socket is root-only.
sudo tests/bench/real_link.py tunnel 10.8.0.1 --json before.json \
     --server-status 'ssh ec2 sudo docker exec vpn-server vpnserverctl status'
# The same path without a VPN: TCP, then UDP at several rates, evenly spread and in bursts of 64.
tests/bench/real_link.py raw 203.0.113.10
```

The speed of an internet link can change within a minute, so compare only what was measured in turns. `--direct <public IP>` adds the same path outside the tunnel to every round, as TCP and as UDP at 100 Mbit/s in bursts. It needs a second iperf3 on the server's public address, with its port open. The client routes the server's own address around the tunnel, so the VPN stays connected.

`tunnel` switches `tunnel.udp_enabled` while it runs and sets it back at the end. `--congestion bbr` uses BBR for the test's own TCP, which copes better with random loss than CUBIC. The sending host needs that module.

## `netns_link.sh` (root)

It runs the tunnel over a simulated link of 1 Gbit/s and 30 ms: clean, with 0.1 % loss, with a small router queue, and with a limit of 120 Mbit/s for UDP only. It measures with `real_link.py`. With `wg` installed it measures kernel WireGuard too.

```sh
sudo tests/bench/netns_link.sh build-prof /tmp/uvpn-link
# UDP_RATE=1000 turns on the server's UDP pacing, here and in netns_profile.sh. The default is 0, off.
sudo LINKS=shallow UDP_OFFLOAD=false WORKERS=1 CONGESTION=bbr tests/bench/netns_link.sh build-prof /tmp/uvpn-link2
```
