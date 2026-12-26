#!/bin/bash
# The tunnel over a simulated internet link: vpn-server and vpn-client in two network namespaces
# with a router between them, which adds delay, loss, a rate limit or a limit for UDP only. Each
# link is measured with real_link.py. Needs root, and about 1 minute per link.
#
#   sudo tests/bench/netns_link.sh [build dir] [output dir]
#   sudo LINKS="clean loss" tests/bench/netns_link.sh ...    # only these links
#   sudo UDP_RATE=1000 tests/bench/netns_link.sh ...         # with the server's UDP pacing
#   sudo CONGESTION=bbr UDP_OFFLOAD=false WORKERS=1 tests/bench/netns_link.sh ...
#
# Links, all with 1 Gbit/s and 30 ms round trip:
#   clean      a large router queue
#   loss       0.1 % of the packets to the client are lost at random
#   shallow    the router queues only 100 packets, so bursts overflow it
#   udpcap     UDP to the client is limited to 120 Mbit/s, TCP is not
# With `wg` installed it also measures kernel WireGuard on each link. Nothing on the host changes.
set -euo pipefail

HERE=$(dirname "$(realpath "$0")")
BUILD=$(realpath "${1:-build-prof}")
OUT=$(realpath -m "${2:-/tmp/uvpn-link}")
LINKS=${LINKS:-clean loss shallow udpcap}
SECONDS_PER_TEST=${SECONDS_PER_TEST:-5}
ROUNDS=${ROUNDS:-3}
DIRECTIONS=${DIRECTIONS:-down}
CONGESTION=${CONGESTION:-cubic}
UDP_OFFLOAD=${UDP_OFFLOAD:-true}
TUN_OFFLOAD=${TUN_OFFLOAD:-true}
WORKERS=${WORKERS:-2}
UDP_RATE=${UDP_RATE:-0} # Mbit/s per client, 0: no pacing
SRV=uvpn-link-srv
RTR=uvpn-link-rtr
CLI=uvpn-link-cli
SERVER_PID=
CLIENT_PID=

die() { echo "netns_link: $*" >&2; exit 1; }

cleanup() {
	set +e
	[ -n "$CLIENT_PID" ] && kill "$CLIENT_PID" 2>/dev/null && wait "$CLIENT_PID" 2>/dev/null
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null && wait "$SERVER_PID" 2>/dev/null
	for ns in $SRV $RTR $CLI; do
		ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null
		ip netns del $ns 2>/dev/null
	done
	rm -rf "$D"
	[ -n "${SUDO_USER:-}" ] && [ -d "$OUT" ] && chown -R "$SUDO_USER:" "$OUT"
}

[ 0 -eq "$(id -u)" ] || die "run it with sudo"
for tool in iperf3 ip tc ethtool python3; do
	command -v $tool >/dev/null || die "$tool is missing"
done
for bin in server/vpn-server client/vpn-client cli/vpnctl cli/vpnserverctl; do
	[ -x "$BUILD/$bin" ] || die "$BUILD/$bin is missing: build $BUILD first"
done
for link in $LINKS; do
	case $link in clean | loss | shallow | udpcap) ;; *) die "no link is called $link" ;; esac
done
for ns in $SRV $RTR $CLI; do
	ip netns list | grep -q "^$ns\b" && die "the namespace $ns exists already"
done
modprobe -a sch_netem cls_u32 act_police sch_ingress
[ bbr != "$CONGESTION" ] || modprobe tcp_bbr
D=$(mktemp -d /tmp/uvpn-link.XXXXXX)
trap cleanup EXIT
mkdir -p "$OUT"

# ---- network: srv 10.99.0.1 - 10.99.0.254 rtr 10.99.1.254 - 10.99.1.2 cli ----

for ns in $SRV $RTR $CLI; do
	ip netns add $ns
	ip -n $ns link set lo up
done
ip link add srv0 netns $SRV type veth peer name rtr-s netns $RTR
ip link add cli0 netns $CLI type veth peer name rtr-c netns $RTR
ip -n $SRV addr add 10.99.0.1/24 dev srv0
ip -n $RTR addr add 10.99.0.254/24 dev rtr-s
ip -n $RTR addr add 10.99.1.254/24 dev rtr-c
ip -n $CLI addr add 10.99.1.2/24 dev cli0
for pair in "$SRV srv0" "$RTR rtr-s" "$RTR rtr-c" "$CLI cli0"; do
	set -- $pair
	# A real wire carries single packets. veth would pass 64 KB ones, and netem would drop them whole.
	ip netns exec "$1" ethtool -K "$2" tso off gso off gro off >/dev/null
	ip -n "$1" link set "$2" up
done
ip -n $SRV route add default via 10.99.0.254
ip -n $CLI route add default via 10.99.1.254
ip netns exec $RTR sysctl -q net.ipv4.ip_forward=1
for ns in $SRV $CLI; do
	# No saved metrics: a connection must not start slowly because of losses on the link before.
	ip netns exec $ns sysctl -q "net.ipv4.tcp_rmem=4096 131072 16777216" \
		"net.ipv4.tcp_wmem=4096 65536 16777216" net.ipv4.tcp_no_metrics_save=1
done

# use_link <name>
use_link() {
	local loss= limit=10000
	[ loss != "$1" ] || loss="loss 0.1%"
	[ shallow != "$1" ] || limit=100
	ip netns exec $RTR tc qdisc del dev rtr-s ingress 2>/dev/null || true
	# shellcheck disable=SC2086 # $loss is two words or none
	ip netns exec $RTR tc qdisc replace dev rtr-c root handle 1: netem delay 15ms rate 1gbit \
		limit $limit $loss
	ip netns exec $RTR tc qdisc replace dev rtr-s root handle 1: netem delay 15ms rate 1gbit \
		limit 10000
	if [ udpcap = "$1" ]; then
		ip netns exec $RTR tc qdisc add dev rtr-s handle ffff: ingress
		ip netns exec $RTR tc filter add dev rtr-s parent ffff: protocol ip u32 \
			match ip protocol 17 0xff police rate 120mbit burst 128k drop
	fi
}

# ---- the VPN ----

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
workers = $WORKERS
[network]
subnet = 10.8.0.0/24
mtu = 1400
ipv6_enabled = false
subnet6 = fd00:8::/64
egress_interface = srv0
dns_servers =
allow_client_to_client = false
tun_offload = $TUN_OFFLOAD
udp_offload = $UDP_OFFLOAD
[limits]
handshakes_in_progress = 16
handshakes_per_ip = 100
lease_minutes = 5
udp_rate_mbit = $UDP_RATE
[logging]
level = debug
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
use_link clean
ip netns exec $SRV "$BUILD/server/vpn-server" -c "$D/server.conf" >"$OUT/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 50); do [ -S "$D/admin.sock" ] && break; sleep 0.1; done
[ -S "$D/admin.sock" ] || { tail -n 5 "$OUT/server.log"; die "the server didn't start"; }
"$BUILD/cli/vpnserverctl" -s "$D/admin.sock" create_user link >/dev/null
"$BUILD/cli/vpnctl" import "$D/clients/bundles/link.bundle" --dir "$D/client" >/dev/null
sed -i "s|^control_socket *=.*|control_socket = $D/client/control.sock|; \
        s|^state_file *=.*|state_file = $D/client/state|; \
        s|^level *=.*|level = info|; \
        s|^\[tunnel\]|[tunnel]\ntun_offload = $TUN_OFFLOAD\nudp_offload = $UDP_OFFLOAD|" "$D/client/client.conf"

# connect: starts the client, or restarts it. The TCP tunnel is one long connection, which would
# otherwise carry its slow speed from one link to the next.
connect() {
	if [ -n "$CLIENT_PID" ]; then
		kill "$CLIENT_PID"
		wait "$CLIENT_PID" || true
	fi
	ip netns exec $CLI "$BUILD/client/vpn-client" -c "$D/client/client.conf" >>"$OUT/client.log" 2>&1 &
	CLIENT_PID=$!
	for _ in $(seq 100); do
		"$BUILD/cli/vpnctl" -s "$D/client/control.sock" status 2>/dev/null |
			grep -q state=RUNNING && break
		sleep 0.1
	done
	ip netns exec $CLI ping -c 1 -W 2 10.8.0.1 >/dev/null || {
		tail -n 5 "$OUT/client.log"
		die "no ping through the tunnel"
	}
}
: >"$OUT/client.log"
connect
ip netns exec $SRV iperf3 -s -B 10.8.0.1 -D

rm -f "$OUT"/*.wg*.json

# ---- WireGuard, as a comparison ----

WG=
if command -v wg >/dev/null && ip -n $SRV link add wg0 type wireguard 2>/dev/null; then
	ip -n $CLI link add wg0 type wireguard
	# Through pipes: Ubuntu's AppArmor profile lets wg read key files only in /etc/wireguard.
	WG_S=$(wg genkey)
	WG_C=$(wg genkey)
	echo "$WG_S" | ip netns exec $SRV wg set wg0 private-key /dev/stdin listen-port 51820 \
		peer "$(echo "$WG_C" | wg pubkey)" allowed-ips 10.9.0.2/32
	echo "$WG_C" | ip netns exec $CLI wg set wg0 private-key /dev/stdin \
		peer "$(echo "$WG_S" | wg pubkey)" allowed-ips 10.9.0.1/32 endpoint 10.99.0.1:51820
	ip -n $SRV addr add 10.9.0.1/24 dev wg0
	ip -n $CLI addr add 10.9.0.2/24 dev wg0
	ip -n $SRV link set wg0 mtu 1400 up
	ip -n $CLI link set wg0 mtu 1400 up
	ip netns exec $SRV iperf3 -s -B 10.9.0.1 -D
	WG=yes
else
	echo "No WireGuard comparison: wg or the kernel module is missing."
fi
sleep 0.3

for link in $LINKS; do
	echo
	echo "== $link"
	use_link "$link"
	connect
	ip netns exec $CLI python3 "$HERE/real_link.py" tunnel 10.8.0.1 --rounds "$ROUNDS" \
		--seconds "$SECONDS_PER_TEST" --directions "$DIRECTIONS" --congestion "$CONGESTION" \
		--vpnctl "$BUILD/cli/vpnctl -s $D/client/control.sock" \
		--server-status "$BUILD/cli/vpnserverctl -s $D/admin.sock status" \
		--json "$OUT/$link.json" | sed -n '/^median/,$p'
	if [ -n "$WG" ]; then
		for round in $(seq "$ROUNDS"); do
			ip netns exec $CLI iperf3 -c 10.9.0.1 -R -O 1 -t "$SECONDS_PER_TEST" -C "$CONGESTION" -J \
				>"$OUT/$link.wg$round.json"
		done
		python3 - "$OUT/$link".wg*.json <<'PY'
import json, statistics, sys
ends = [json.load(open(path))["end"] for path in sys.argv[1:]]
speeds = [end["sum_received"]["bits_per_second"] / 1e6 for end in ends]
again = statistics.median(end["sum_sent"]["retransmits"] for end in ends)
print(f"transport=wireguard  direction=down  mbit={statistics.median(speeds):.2f}  "
      f"retransmits={again}  lowest={min(speeds):.2f}  highest={max(speeds):.2f}")
PY
	fi
	ip netns exec $RTR tc -s qdisc show dev rtr-c >"$OUT/$link.router.txt"
	ip netns exec $RTR tc -s filter show dev rtr-s parent ffff: >>"$OUT/$link.router.txt" 2>/dev/null || true
done
echo
echo "Results in $OUT: <link>.json (every number), <link>.router.txt (the router's drops), and the"
echo "logs of both programs. server.log says where packets were dropped."
