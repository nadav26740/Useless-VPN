#!/usr/bin/env bash
# Old and new programs together, without root (SRD/docs/08-testing.md §2d).
#
#   tests/compat/run.sh <build folder> [<old build folder>]
#
# Each pair of client and server gets its own vpn-server (test mode --no-root --no-tun) on
# 127.0.0.1, and all pairs run at the same time. Without an old build only new with new runs.
# The old build comes from tests/compat/build_old.sh. Both must be Debug builds.
set -u
[ 1 -eq $# ] || [ 2 -eq $# ] || { echo "usage: $0 <build folder> [<old build folder>]" >&2; exit 2; }
NEW=$(realpath -- "$1") || exit 2
OLD=
[ 1 -eq $# ] || OLD=$(realpath -- "$2") || exit 2
D=$(mktemp -d "${TMPDIR:-/tmp}/uvpn-compat.XXXXXX") || exit 1
# Both sides use this machine's OpenSSL, and v0.5.0 takes its defaults, which have the same order.
BEST=$("$NEW/tests/compat_client" --key-exchange) || exit 2
trap 'exit 130' INT TERM
trap 'kill $(jobs -p) 2>/dev/null; wait; rm -rf -- "$D"' EXIT
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1}

# client_program <build folder>: compat_client, under the name it has in that build.
client_program() {
	local name
	for name in tests/compat_client tests/test_integration_compat_client; do
		[ ! -x "$1/$name" ] || { echo "$1/$name"; return; }
	done
	echo "compat: $1 has no compat_client" >&2
	return 1
}

check() {
	local what=$1
	shift
	if "$@"; then echo "  ok    $what"; else echo "  FAIL  $what"; FAILED=1; fi
}

quiet() { "$@" >/dev/null; }
admin() { "$SERVER/cli/vpnserverctl" -s "$dir/admin.sock" "$@"; }
rows() { admin sessions 2>/dev/null | tail -n +2 | grep -c .; }
logged() { grep -qF -- "$1" "$dir/server.log"; }
rekeyed() { [ 2 -le "$(grep -cF 'ctrl tx REKEY_ACK' "$dir/server.log")" ]; }
no_sanitizer_report() { ! grep -hE 'ERROR: (Address|Leak)Sanitizer|runtime error:' "$dir"/*.log; }

# start_server: ports are picked at random, so a busy one means another try.
start_server() {
	local try i tcp udp
	for try in 1 2 3 4 5; do
		tcp=$((20000 + RANDOM % 10000))
		udp=$((20000 + RANDOM % 10000))
		sed "s/@TCP@/$tcp/; s/@UDP@/$udp/" "$dir/server.conf.in" >"$dir/server.conf"
		# setpriv: the server never outlives this script.
		setpriv --pdeathsig KILL "$SERVER/server/vpn-server" -c "$dir/server.conf" --no-root --no-tun \
			>"$dir/server.log" 2>&1 </dev/null &
		PID=$!
		for ((i = 0; i < 100; ++i)); do
			! admin status >/dev/null 2>&1 || return 0
			kill -0 "$PID" 2>/dev/null || break
			sleep 0.1
		done
		kill "$PID" 2>/dev/null
		wait "$PID" 2>/dev/null
	done
	return 1
}

# pair <client build> <server build> <protocol>: every check for one client and one server.
pair() {
	local CLIENT=$1 SERVER=$2 protocol=$3 dir=$4 program
	PID=     # not local: the trap runs outside this function
	FAILED=0
	trap '[ -z "$PID" ] || kill "$PID" 2>/dev/null' EXIT
	program=$(client_program "$CLIENT") || return 1
	mkdir -p "$dir/clients/bundles"
	chmod 700 "$dir/clients" "$dir/clients/bundles"
	(umask 077 && : >"$dir/clients/authorized_clients")
	cat >"$dir/server.conf.in" <<CONF
[server]
listen = 127.0.0.1
tcp_port = @TCP@
udp_port = @UDP@
public_address = 127.0.0.1
max_clients = 4
workers = 2
[network]
subnet = 10.8.0.0/24
ipv6_enabled = false
dns_servers =
[limits]
handshakes_per_ip = 100
[logging]
level = debug
file =
[paths]
host_key = $dir/host_key
authorized_clients = $dir/clients/authorized_clients
users_dir = $dir/clients/bundles
admin_socket = $dir/admin.sock
state_file = $dir/server.state
[process]
user = nobody
CONF
	"$SERVER/cli/vpnctl" keygen "$dir/host_key" >/dev/null || return 1
	start_server || { echo "  FAIL  the server didn't start"; tail -n 5 "$dir/server.log"; return 1; }

	check "the server makes the user" quiet admin create_user alice
	check "the client imports the bundle" quiet \
		"$CLIENT/cli/vpnctl" import "$dir/clients/bundles/alice.bundle" --dir "$dir/alice"
	timeout 60 "$program" "$dir/alice/client.conf" >"$dir/steps" 2>"$dir/client.log" || FAILED=1
	grep -vE '^(protocol|key_exchange)=' "$dir/steps"
	check "the UDP keys were renewed at least twice" rekeyed
	# Only new programs can say which protocol and key exchange a session uses.
	if [ "$CLIENT" = "$NEW" ]; then
		check "the client says protocol $protocol" grep -qx "protocol=$protocol" "$dir/steps"
		check "the client says key exchange $BEST" grep -qx "key_exchange=$BEST" "$dir/steps"
	fi
	if [ "$SERVER" = "$NEW" ]; then
		check "the server says protocol $protocol" logged "session alice: protocol $protocol,"
		check "the server says key exchange $BEST" logged ", key exchange $BEST"
	fi
	check "no session is left" [ 0 -eq "$(rows)" ]
	check "the server forgets the user" quiet admin delete_user alice
	timeout 60 "$program" "$dir/alice/client.conf" --refused 2>>"$dir/client.log" || FAILED=1
	check "the server stops" quiet admin shutdown
	wait "$PID"
	check "its exit code is 0" [ 0 -eq $? ]
	PID=
	check "no sanitizer report" no_sanitizer_report
	return "$FAILED"
}

names=()
pids=()
# start <name> <client build> <server build> <protocol>
start() {
	local dir="$D/${#names[@]}"
	mkdir "$dir"
	(pair "$2" "$3" "$4" "$dir") >"$dir.out" 2>&1 &
	pids+=($!)
	names+=("$1")
}

start "new client, new server" "$NEW" "$NEW" 3
if [ -n "$OLD" ]; then
	start "new client, old server" "$NEW" "$OLD" 2
	start "old client, new server" "$OLD" "$NEW" 2
	start "old client, old server" "$OLD" "$OLD" 2 # shows that a failure above is about the pair
fi

failed=0
for i in "${!names[@]}"; do
	wait "${pids[$i]}"
	rc=$?
	echo "== ${names[$i]}"
	cat "$D/$i.out"
	[ 0 -ne "$rc" ] || continue
	failed=1
	for log in client server; do
		echo "-- the end of $log.log"
		tail -n 25 "$D/$i/$log.log" 2>/dev/null
	done
done
[ 0 -eq "$failed" ] && echo "passed" || echo "FAILED"
exit "$failed"
