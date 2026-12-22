#!/usr/bin/env bash
# End-to-end test of an upgrade from an old release (SRD/docs/08-testing.md §3).
#
#   sudo tests/e2e/run_compat.sh <build folder> <old build folder>
#
# The old build comes from tests/compat/build_old.sh. The keys, the bundle and the configs are made
# once by the old programs. Then first the server and later the client is replaced by the new one.
#
# vpn-cli (10.99.0.2) --- veth --- vpn-srv (10.99.0.1, vpn-server)
set -u
[ 2 -eq $# ] || { echo "usage: sudo $0 <build folder> <old build folder>" >&2; exit 2; }
OLD=$(realpath -- "$2") || exit 2
NEW=$(realpath -- "$1") || exit 2
set -- "$NEW" "$OLD" # lib.sh reads the first one
cd "$(dirname -- "$0")/../.." || exit 1
. tests/e2e/lib.sh

CLI=vpn-cli
for bin in server/vpn-server client/vpn-client cli/vpnctl cli/vpnserverctl; do
	[ -x "$OLD/$bin" ] || { echo "e2e: $OLD/$bin is missing: tests/compat/build_old.sh" >&2; exit 1; }
done

# old|new <function...>: runs a function of lib.sh with that build's programs.
old() { local BUILD=$OLD; "$@"; }
new() { local BUILD=$NEW; "$@"; }

begin $SRV $CLI
veth $SRV veth-srv 10.99.0.1/24 $CLI veth-cli 10.99.0.2/24
ip -n $CLI route add default via 10.99.0.1
settle

restored() {
	client_snapshot "$1" >"$D/$1.after"
	same_file "$D/$1.before" "$D/$1.after"
}
tunnel_over_udp() { field_is alice transport udp && nping $CLI -c 3 -W 2 10.8.0.1; }
# session_protocol <user>: the protocol in the new server's `vpnserverctl sessions`.
session_protocol() {
	admin sessions | awk -v user="$1" '
		1 == NR { for (i = 1; i <= NF; ++i) column[$i] = i; next }
		user == $column["name"] { print $column["protocol"] }'
}

section "everything is old"
old server_files
old new_host_key >/dev/null
server_conf IPV6=false
old start_server
need "create_user and import" old new_client alice $CLI
client_snapshot alice >"$D/alice.before"
old start_client alice
need "RUNNING within 10 s" wait_for 10 old running alice
check "the tunnel works over UDP" old tunnel_over_udp

section "the server is upgraded"
next=$(old next_reconnect alice)
old end_server TERM
new start_server
need "the old client is RUNNING again" wait_for 60 old running alice "$next"
check "the tunnel works over UDP" old tunnel_over_udp
check "the server says protocol 2" same "$(new session_protocol alice)" 2

section "the client is upgraded"
old end_client alice TERM
check "the old client's exit code is 0" same "$RC" 0
check "routes, firewall and resolv.conf are as before" restored alice
new start_client alice
need "the new client is RUNNING" wait_for 10 new running alice
check "no fingerprint question" not logged alice "is not in known_hosts"
check "the tunnel works over UDP" new tunnel_over_udp
check "the client says protocol 3" new field_is alice protocol 3
check "the server says protocol 3" same "$(new session_protocol alice)" 3

section "the server goes back to the old version"
next=$(new next_reconnect alice)
new end_server TERM
check "the new server's exit code is 0" same "$RC" 0
old start_server
need "the new client is RUNNING again" wait_for 60 new running alice "$next"
check "the tunnel works over UDP" new tunnel_over_udp
check "the client says protocol 2" new field_is alice protocol 2
new end_client alice TERM
check "the new client's exit code is 0" same "$RC" 0
check "routes, firewall and resolv.conf are as before" restored alice

old end_server TERM
check "the old server's exit code is 0" same "$RC" 0
