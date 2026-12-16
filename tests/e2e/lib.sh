# Shared by run.sh and run_server.sh (SRD/docs/08-testing.md §3). Sourced, not run.
#
# Everything happens in network namespaces made here, and each client gets its own small /etc, so
# the host's network and its /etc/resolv.conf are never touched. The keys are made for the run and
# deleted after it. Only the logs stay, and only when something failed.

BUILD=$(realpath -- "${1:-build}")
SRV=vpn-srv
D=             # configs, keys, sockets and state files of this run
OUT=           # logs
PASSED=0
FAILED=0
RC=            # exit code of the last process that wait_exit saw
NAMESPACES=()  # made by this run
HELPERS=()     # PIDs of listeners and watchers
SERVER_PID=
declare -A CLIENT_PID CLIENT_NS MARK
exec 9>&1 # finish() may run while a command's output is redirected

# ---- results ----

section() { echo "== $*"; }

# check <text> <command...>: runs the command and counts the result.
check() {
	local what=$1
	shift
	if "$@"; then
		PASSED=$((PASSED + 1))
		echo "  ok    $what"
	else
		FAILED=$((FAILED + 1))
		echo "  FAIL  $what"
	fi
}

# need <text> <command...>: a check that the rest of the run depends on.
need() {
	local before=$FAILED
	check "$@"
	[ "$before" -eq "$FAILED" ] || { echo "e2e: can't go on without this" >&2; exit 1; }
}

die() {
	FAILED=$((FAILED + 1))
	echo "e2e: $*" >&2
	exit 1
}

not() { ! "$@"; }
quiet() { "$@" >/dev/null; }
same() { [ "$1" = "$2" ] || { echo "        got '$1', expected '$2'"; return 1; }; }

# same_file <before> <after>: prints what changed.
same_file() { diff -u "$1" "$2" | sed 's/^/        /'; return "${PIPESTATUS[0]}"; }

# wait_for <seconds> <command...>: waits until the command succeeds.
wait_for() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 0.1
	done
}

# wait_exit <pid> <seconds>: waits for a child to end and puts its exit code in RC.
wait_exit() {
	local end=$((SECONDS + $2))
	while kill -0 "$1" 2>/dev/null; do
		if [ "$SECONDS" -ge "$end" ]; then
			RC=running
			return 1
		fi
		sleep 0.1
	done
	wait "$1" 2>/dev/null
	RC=$?
}

# ---- start and end of a run ----

begin() {
	local tool bin ns
	[ 0 -eq "$(id -u)" ] || { echo "e2e: run it with sudo" >&2; exit 1; }
	for tool in ip nft ping python3 unshare sysctl; do
		command -v "$tool" >/dev/null || { echo "e2e: $tool is missing" >&2; exit 1; }
	done
	for bin in server/vpn-server client/vpn-client cli/vpnctl cli/vpnserverctl; do
		[ -x "$BUILD/$bin" ] || { echo "e2e: $BUILD/$bin is missing: build it first" >&2; exit 1; }
	done
	for ns in "$@"; do
		if ip netns list | grep -qw -- "$ns"; then
			echo "e2e: the namespace $ns exists already. If an earlier run left it: sudo ip netns del $ns" >&2
			exit 1
		fi
	done
	trap finish EXIT
	trap 'exit 130' INT TERM
	D=$(mktemp -d /tmp/uvpn-e2e-run.XXXXXX)
	OUT=$(mktemp -d /tmp/uvpn-e2e-logs.XXXXXX)
	chmod 755 "$D" # the server reads it as nobody after the privilege drop
	for ns in "$@"; do
		ip netns add "$ns" || die "can't make the namespace $ns"
		NAMESPACES+=("$ns")
		# Without duplicate address detection the addresses work at once and snapshots are stable.
		ip netns exec "$ns" sysctl -qw net.ipv6.conf.{all,default}.{disable_ipv6,accept_dad}=0 \
			net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
		ip -n "$ns" link set lo up
		# Somebody else's firewall rules: they must survive everything.
		ip netns exec "$ns" nft 'table inet e2e_other { chain c { tcp dport 9 accept; }; }'
	done
}

finish() {
	local code=$? pid ns
	trap '' INT TERM
	exec 1>&9
	# Ctrl+C, or an error that no check counted: never report that as passed.
	[ 0 -eq "$code" ] || [ 0 -ne "$FAILED" ] || FAILED=1
	for pid in "${CLIENT_PID[@]}" $SERVER_PID "${HELPERS[@]}"; do kill "$pid" 2>/dev/null; done
	for pid in "${CLIENT_PID[@]}" $SERVER_PID "${HELPERS[@]}"; do
		wait_exit "$pid" 10 || kill -9 "$pid" 2>/dev/null
	done
	for ns in "${NAMESPACES[@]}"; do ip netns del "$ns"; done
	rm -rf -- "$D"
	if grep -lE 'ERROR: (Address|Leak)Sanitizer|runtime error:' "$OUT"/*.log 2>/dev/null; then
		echo "  FAIL  the sanitizers reported errors in the logs above"
		FAILED=$((FAILED + 1))
	fi
	echo
	if [ 0 -eq "$FAILED" ]; then
		echo "passed: all $PASSED checks"
		rm -rf -- "$OUT"
		exit 0
	fi
	[ -z "${SUDO_USER:-}" ] || chown -R "$SUDO_USER:" "$OUT"
	echo "FAILED: $FAILED failed, $PASSED passed. Logs: $OUT"
	exit 1
}

# ---- network ----

# settle: the kernel adds link-local addresses and routes a moment after a link is up.
settle() { sleep 1; }

# veth <ns1> <name1> <address1> <ns2> <name2> <address2>
veth() {
	ip link add "$2" netns "$1" type veth peer name "$5" netns "$4" &&
		ip -n "$1" addr add "$3" dev "$2" && ip -n "$4" addr add "$6" dev "$5" &&
		ip -n "$1" link set "$2" up && ip -n "$4" link set "$5" up || die "can't join $1 and $4"
}

# nping <ns> <ping arguments...>
nping() { local ns=$1; shift; ip netns exec "$ns" ping -q "$@" >/dev/null 2>&1; }

# tcp_open <ns> <ip> <port>: a TCP connection works.
tcp_open() {
	ip netns exec "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null
}

# has_route <ns> <-4|-6> <regex>
has_route() { ip -n "$1" "$2" route show | grep -qE -- "$3"; }
has_link() { ip -n "$1" link show "$2" >/dev/null 2>&1; }
has_nft_table() { ip netns exec "$1" nft list table inet "$2" >/dev/null 2>&1; }

# listen_tcp <ns> <ip> <port>: accepts and closes connections until the end of the run.
listen_tcp() {
	ip netns exec "$1" python3 -I -c '
import socket, sys
s = socket.create_server((sys.argv[1], int(sys.argv[2])))
while True:
    s.accept()[0].close()' "$2" "$3" >/dev/null 2>"$OUT/listen_tcp.log" </dev/null &
	HELPERS+=($!)
	wait_for 5 tcp_open "$1" "$2" "$3" || die "the TCP listener didn't start"
}

# echo_udp <ns> <ip> <port>: logs "<source ip> <text>" to $OUT/echo.log and answers with the source.
echo_udp() {
	ip netns exec "$1" python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, peer = s.recvfrom(2048)
    print(peer[0], data.decode(errors="replace"), flush=True)
    s.sendto(peer[0].encode(), peer)' "$2" "$3" >"$OUT/echo.log" 2>&1 </dev/null &
	HELPERS+=($!)
}

# seen_as <ns> <ip> <port>: asks echo_udp which source address it sees.
seen_as() {
	ip netns exec "$1" python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b"who am I", (sys.argv[1], int(sys.argv[2])))
print(s.recv(64).decode())' "$2" "$3" 2>/dev/null
}

# send_raw <ns> <source ip> <ip> <port> <text> <count>: UDP packets with a source of our choice.
send_raw() {
	ip netns exec "$1" python3 -I -c '
import socket, struct, sys
src, dst, port, text, count = sys.argv[1:]
data = text.encode()
udp = struct.pack("!HHHH", 40000, int(port), 8 + len(data), 0) + data
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                 socket.inet_aton(src), socket.inet_aton(dst))
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
for _ in range(int(count)):
    s.sendto(ip + udp, (dst, 0))' "${@:2}"
}

# ---- server ----

# server_conf <key=value...>: writes server.conf. The keys are the capital words below.
server_conf() {
	local LISTEN=10.99.0.1 EGRESS=veth-srv IPV6=false DNS= CLIENT_TO_CLIENT=false
	local "$@"
	# handshakes_per_ip is 5 by default: these scripts reconnect more often than that.
	cat >"$D/server.conf" <<CONF
[server]
listen = $LISTEN
tcp_port = 4443
udp_port = 45550
public_address = $LISTEN
max_clients = 4
workers = 2
[network]
subnet = 10.8.0.0/24
mtu = 1400
ipv6_enabled = $IPV6
subnet6 = fd00:8::/64
egress_interface = $EGRESS
dns_servers = $DNS
allow_client_to_client = $CLIENT_TO_CLIENT
[limits]
handshakes_in_progress = 16
handshakes_per_ip = 100
lease_minutes = 5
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
CONF
}

# new_host_key: prints the public key line.
new_host_key() {
	rm -f "$D/host_key"
	"$BUILD/cli/vpnctl" keygen "$D/host_key" || die "can't make the host key"
}

server_files() {
	mkdir -p "$D/clients/bundles"
	touch "$D/clients/authorized_clients"
	chown -R nobody: "$D/clients"
	chmod 700 "$D/clients" "$D/clients/bundles"
	chmod 600 "$D/clients/authorized_clients"
}

admin() { "$BUILD/cli/vpnserverctl" -s "$D/admin.sock" "$@" 2>/dev/null; }

# admin_field <key>: one field of `vpnserverctl status`.
admin_field() { admin status | tr ' ' '\n' | sed -n "s/^$1=//p"; }
server_ready() { [ RUNNING = "$(admin_field state)" ]; }
sessions_are() { [ "$1" = "$(admin_field sessions)" ]; }

# session_ip <user>: the tunnel IP in `vpnserverctl sessions`.
session_ip() {
	admin sessions | awk -v user="$1" '
		1 == NR { for (i = 1; i <= NF; ++i) column[$i] = i; next }
		user == $column["name"] { print $column["tun_ip"] }'
}

# start_server: waits until it is ready. LeakSanitizer can't inspect a process that dropped its
# privileges, so it is off here: it could change the exit code.
start_server() {
	mark server
	ip netns exec $SRV env ASAN_OPTIONS=detect_leaks=0 "$BUILD/server/vpn-server" -v \
		-c "$D/server.conf" >>"$OUT/server.log" 2>&1 </dev/null &
	SERVER_PID=$!
	if ! wait_for 10 server_ready; then
		tail -n 5 "$OUT/server.log"
		die "the server didn't start"
	fi
}

# end_server <signal>: exit code in RC.
end_server() {
	kill "-$1" "$SERVER_PID"
	wait_exit "$SERVER_PID" 10 || die "the server didn't stop"
	SERVER_PID=
}

server_snapshot() {
	ip netns exec $SRV sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
	ip netns exec $SRV nft list ruleset
	ip -n $SRV -br addr
	ip -n $SRV -4 route show table all
	ip -n $SRV -6 route show table all
}

# ---- clients ----

# client_etc <name>: the /etc that the client sees. It is a mount of its own, so the state file and
# the resolv.conf backup are on another one, as on a host with a separate /var.
client_etc() {
	mkdir -p "$D/$1-etc/ssl"
	cp /etc/ld.so.cache "$D/$1-etc/"
	cp /etc/ssl/openssl.cnf "$D/$1-etc/ssl/" 2>/dev/null
	printf 'nameserver 192.0.2.1\nsearch e2e.test\n' >"$D/$1-etc/resolv.conf"
}

# new_client <name> <ns>: creates the user on the running server and installs its bundle.
new_client() {
	CLIENT_NS[$1]=$2
	client_etc "$1"
	admin create_user "$1" >/dev/null || return 1
	"$BUILD/cli/vpnctl" import "$D/clients/bundles/$1.bundle" --dir "$D/$1" >/dev/null || return 1
	sed -i "s|^control_socket *=.*|control_socket = $D/$1/control.sock|; \
	        s|^state_file *=.*|state_file = $D/$1/state|" "$D/$1/client.conf"
}

# start_client <name>: a private mount namespace puts the client's own folder over /etc.
start_client() {
	mark "$1"
	ip netns exec "${CLIENT_NS[$1]}" unshare --mount --propagation private \
		sh -ec 'mount --bind "$1" /etc; shift; exec "$@"' sh "$D/$1-etc" \
		"$BUILD/client/vpn-client" -v -c "$D/$1/client.conf" >>"$OUT/$1.log" 2>&1 </dev/null &
	CLIENT_PID[$1]=$!
}

# end_client <name> <signal>: exit code in RC.
end_client() {
	kill "-$2" "${CLIENT_PID[$1]}"
	client_exit "$1" 15 || die "$1 didn't stop"
}

# client_exit <name> <seconds>: waits for the client to end by itself. Exit code in RC.
client_exit() {
	wait_exit "${CLIENT_PID[$1]}" "$2" || return 1
	unset "CLIENT_PID[$1]"
}

# ctl <name> <vpnctl arguments...>
ctl() { local name=$1; shift; "$BUILD/cli/vpnctl" -s "$D/$name/control.sock" "$@" 2>/dev/null; }

# field <name> <key>: one field of `vpnctl status`.
field() { ctl "$1" status | sed -n "s/^$2=//p"; }
field_is() { [ "$3" = "$(field "$1" "$2")" ]; }
client_ip() { field "$1" tun_ip | sed 's|/.*||'; }

# running <name> [<reconnects>]: RUNNING, after at least that many reconnects. Without the number a
# client that hasn't noticed the lost connection yet would count.
running() {
	local status
	status=$(ctl "$1" status) || return 1
	grep -qx state=RUNNING <<<"$status" &&
		[ "$(sed -n 's/^reconnects=//p' <<<"$status")" -ge "${2:-0}" ]
}
next_reconnect() { echo $(($(field "$1" reconnects) + 1)); }

client_snapshot() {
	local ns=${CLIENT_NS[$1]} etc=$D/$1-etc
	ip -n "$ns" -br addr
	ip -n "$ns" -4 route show table all
	ip -n "$ns" -6 route show table all
	ip netns exec "$ns" nft list ruleset
	ls -A "$etc"
	stat -c '%N %F %a %u:%g' "$etc/resolv.conf"
	cat "$etc/resolv.conf"
}

# ---- logs ----

# mark <log>: logged() looks only at what comes after this.
mark() {
	touch "$OUT/$1.log"
	MARK[$1]=$(wc -l <"$OUT/$1.log")
}

# logged <log> <text>
logged() { tail -n "+$((MARK[$1] + 1))" "$OUT/$1.log" | grep -F -- "$2" >/dev/null; }
