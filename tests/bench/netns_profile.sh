#!/bin/bash
# Profiles a real tunnel: vpn-server and vpn-client in two network namespaces joined by a veth pair,
# iperf3 through the tunnel, and perf on the whole system (kernel included). Needs root.
#
#   sudo tests/bench/netns_profile.sh [build dir] [output dir]
#   sudo TUN_OFFLOAD=false tests/bench/netns_profile.sh ...   # no TUN offloads on either side
#   sudo CLIENT_TUN_OFFLOAD=false tests/bench/netns_profile.sh ...   # only the server has them
#   (SERVER_TUN_OFFLOAD likewise; each defaults to TUN_OFFLOAD, which defaults to true)
#   sudo UDP_OFFLOAD=false tests/bench/netns_profile.sh ...   # no UDP GSO/GRO on the sockets
#
# Build dir: a build with frame pointers, e.g.
#   cmake -S . -B build-prof -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS=-fno-omit-frame-pointer
# Output: per test the iperf3 result, the CPU time vpn-server and vpn-client used, and perf reports.
# Nothing on the host changes: the server's NAT and forwarding live in its namespace.
set -euo pipefail

BUILD=$(realpath "${1:-build-prof}")
OUT=$(realpath -m "${2:-/tmp/uvpn-profile}")
SECONDS_PER_TEST=${SECONDS_PER_TEST:-10}
TUN_OFFLOAD=${TUN_OFFLOAD:-true}
SERVER_TUN_OFFLOAD=${SERVER_TUN_OFFLOAD:-$TUN_OFFLOAD}
CLIENT_TUN_OFFLOAD=${CLIENT_TUN_OFFLOAD:-$TUN_OFFLOAD}
UDP_OFFLOAD=${UDP_OFFLOAD:-true}
SRV=uvpn-prof-srv
CLI=uvpn-prof-cli
D=$(mktemp -d /tmp/uvpn-prof.XXXXXX)
SERVER_PID=
CLIENT_PID=

die() { echo "netns_profile: $*" >&2; exit 1; }
[ 0 -eq "$(id -u)" ] || die "run it with sudo"
for tool in iperf3 perf ip; do command -v $tool >/dev/null || die "$tool is missing"; done
for bin in server/vpn-server client/vpn-client cli/vpnctl cli/vpnserverctl; do
	[ -x "$BUILD/$bin" ] || die "$BUILD/$bin is missing: build $BUILD first"
done

cleanup() {
	set +e
	[ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null && wait "$CLIENT_PID" 2>/dev/null
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null
	ip netns pids $SRV 2>/dev/null | xargs -r kill 2>/dev/null
	ip netns pids $CLI 2>/dev/null | xargs -r kill 2>/dev/null
	ip netns del $SRV 2>/dev/null
	ip netns del $CLI 2>/dev/null
	rm -rf "$D"
	[ -n "${SUDO_USER:-}" ] && [ -d "$OUT" ] && chown -R "$SUDO_USER:" "$OUT"
}
trap cleanup EXIT
mkdir -p "$OUT"

echo "== namespaces"
ip netns add $SRV
ip netns add $CLI
ip link add veth-prof-s type veth peer name veth-prof-c
ip link set veth-prof-s netns $SRV
ip link set veth-prof-c netns $CLI
ip -n $SRV addr add 10.99.0.1/24 dev veth-prof-s
ip -n $CLI addr add 10.99.0.2/24 dev veth-prof-c
for ns in $SRV $CLI; do ip -n $ns link set lo up; done
ip -n $SRV link set veth-prof-s up
ip -n $CLI link set veth-prof-c up
ip -n $CLI route add default via 10.99.0.1

echo "== server"
mkdir -p "$D/clients/bundles" "$D/client"
"$BUILD/cli/vpnctl" keygen "$D/host_key" >/dev/null
touch "$D/clients/authorized_clients"
chown -R nobody: "$D/clients"
chmod 700 "$D/clients" "$D/clients/bundles"
chmod 600 "$D/clients/authorized_clients"
chmod 755 "$D"
cat >"$D/server.conf" <<EOF
[server]
listen = 10.99.0.1
tcp_port = 4443
udp_port = 45550
public_address = 10.99.0.1
max_clients = 4
workers = 2
[network]
subnet = 10.8.0.0/24
mtu = 1400
ipv6_enabled = false
subnet6 = fd00:8::/64
egress_interface = veth-prof-s
dns_servers =
allow_client_to_client = false
tun_offload = ${SERVER_TUN_OFFLOAD}
udp_offload = ${UDP_OFFLOAD}
[limits]
handshakes_in_progress = 16
handshakes_per_ip = 5
lease_minutes = 5
udp_rate_mbit = ${UDP_RATE:-0}
[logging]
level = warn
file =
[paths]
host_key = $D/host_key
authorized_clients = $D/clients/authorized_clients
users_dir = $D/clients/bundles
admin_socket = $D/admin.sock
state_file = $D/server.state
[process]
user = nobody
EOF
ip netns exec $SRV "$BUILD/server/vpn-server" -c "$D/server.conf" &
SERVER_PID=$!
for _ in $(seq 50); do [ -S "$D/admin.sock" ] && break; sleep 0.1; done
[ -S "$D/admin.sock" ] || die "the server didn't start"

echo "== client"
"$BUILD/cli/vpnserverctl" -s "$D/admin.sock" create_user prof >/dev/null
"$BUILD/cli/vpnctl" import "$D/clients/bundles/prof.bundle" --dir "$D/client" >/dev/null
sed -i "s|^control_socket *=.*|control_socket = $D/client/control.sock|; \
        s|^state_file *=.*|state_file = $D/client/state|; \
        s|^level *=.*|level = warn|; \
        s|^\[tunnel\]|[tunnel]\ntun_offload = $CLIENT_TUN_OFFLOAD\nudp_offload = $UDP_OFFLOAD|" "$D/client/client.conf"
ip netns exec $CLI "$BUILD/client/vpn-client" -c "$D/client/client.conf" &
CLIENT_PID=$!
VPNCTL=("$BUILD/cli/vpnctl" -s "$D/client/control.sock")

# wait_status <pattern>: waits until `vpnctl status` matches.
wait_status() {
	for _ in $(seq 100); do
		"${VPNCTL[@]}" status 2>/dev/null | grep -q "$1" && return 0
		sleep 0.1
	done
	"${VPNCTL[@]}" status || true
	die "the client never reached '$1'"
}
wait_status 'state=RUNNING'
ip netns exec $CLI ping -c 1 -W 2 10.8.0.1 >/dev/null || die "no ping through the tunnel"
ip netns exec $SRV iperf3 -s -B 10.8.0.1 -D --pidfile "$D/iperf3.pid"
sleep 0.3

# cpu_ticks <pid>: user + system clock ticks of a process and all its threads.
cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }

# run_test <name> <iperf3 arguments...>
run_test() {
	local name=$1
	shift
	echo "== $name"
	local s0 c0
	s0=$(cpu_ticks $SERVER_PID)
	c0=$(cpu_ticks $CLIENT_PID)
	perf record -q -a -g --call-graph fp -F 999 -o "$OUT/$name.perf.data" -- sleep $((SECONDS_PER_TEST - 1)) \
		2>/dev/null &
	local perf_pid=$!
	ip netns exec $CLI iperf3 -c 10.8.0.1 -t "$SECONDS_PER_TEST" -J "$@" >"$OUT/$name.iperf.json" || true
	wait $perf_pid || true
	local s1 c1 hz
	s1=$(cpu_ticks $SERVER_PID)
	c1=$(cpu_ticks $CLIENT_PID)
	hz=$(getconf CLK_TCK)
	python3 - "$OUT/$name.iperf.json" "$name" $(((s1 - s0))) $(((c1 - c0))) "$hz" "$SECONDS_PER_TEST" \
		<<'EOF' | tee -a "$OUT/summary.txt"
import json, sys
path, name, server_ticks, client_ticks, hz, seconds = sys.argv[1:]
result = json.load(open(path))
end = result.get("end", {})
summary = end.get("sum_received") or end.get("sum") or {}
bits = summary.get("bits_per_second", 0)
packets = summary.get("packets")
lost = summary.get("lost_percent")
server_cpu = int(server_ticks) / int(hz) / float(seconds) * 100
client_cpu = int(client_ticks) / int(hz) / float(seconds) * 100
extra = f" packets/s={packets / float(seconds):.0f} lost={lost:.1f}%" if packets else ""
print(f"{name:<20} {bits / 1e6:8.0f} Mbit/s  vpn-server CPU={server_cpu:5.1f}%  "
      f"vpn-client CPU={client_cpu:5.1f}%{extra}")
EOF
	perf report -i "$OUT/$name.perf.data" --no-children --sort comm,dso,sym -g none -q \
		--comms vpn-server,vpn-client 2>/dev/null | head -60 >"$OUT/$name.top.txt" || true
	perf report -i "$OUT/$name.perf.data" --no-children --sort comm,dso -g none -q \
		2>/dev/null | head -25 >"$OUT/$name.dso.txt" || true
}

: >"$OUT/summary.txt"
for transport in udp tcp; do
	if [ udp = $transport ]; then value=true; else value=false; fi
	"${VPNCTL[@]}" set tunnel.udp_enabled $value >/dev/null
	wait_status "transport=$transport"
	run_test "${transport}_tcp_up"
	run_test "${transport}_tcp_down" -R
	run_test "${transport}_udp_64b" -u -b 0 -l 64
	run_test "${transport}_udp_64b_down" -u -b 0 -l 64 -R
done
echo
echo "Results in $OUT: summary.txt, <test>.top.txt (hottest functions of vpn-server and vpn-client,"
echo "kernel included), <test>.dso.txt, <test>.perf.data (perf report -i ...)."
