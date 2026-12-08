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
                                       --size 1400 --count 200000 --burst 32 [--offload 1]
```

`crypto` measures sealing and opening only. `--offload 1` gives the server's vpns0 TCP offloads (`vpn/offload.hpp`): the packets are segments of one TCP flow, the internet writes one super-packet of `--burst` segments, and the server joins the client's segments. Counts stay in segments. The output gives packets per second and nanoseconds per packet.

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
```

For each test it writes the throughput and the CPU that `vpn-server` and `vpn-client` used to `summary.txt`. It also writes the hottest functions of both processes to `<test>.top.txt`.
