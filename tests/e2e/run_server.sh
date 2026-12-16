#!/usr/bin/env bash
# End-to-end test of the server with two clients (SRD/docs/08-testing.md §3).
#
#   sudo tests/e2e/run_server.sh [build folder]     (default: build)
#
# vpn-cli1 (10.99.1.2) ---\
#                          vpn-srv (vpn-server on 10.99.0.1) --- vpn-net (10.98.0.1, "internet")
# vpn-cli2 (10.99.2.2) ---/                         10.98.0.254
set -u
cd "$(dirname -- "$0")/../.." || exit 1
. tests/e2e/lib.sh

CLI1=vpn-cli1
CLI2=vpn-cli2
NET=vpn-net
NAT_TABLE=useless_vpn_nat
INTERNET=10.98.0.1
EGRESS_IP=10.98.0.254

begin $SRV $CLI1 $CLI2 $NET
veth $SRV veth-srv1 10.99.1.1/24 $CLI1 veth-cli1 10.99.1.2/24
veth $SRV veth-srv2 10.99.2.1/24 $CLI2 veth-cli2 10.99.2.2/24
veth $SRV veth-out $EGRESS_IP/24 $NET veth-net $INTERNET/24
ip -n $SRV addr add 10.99.0.1/32 dev lo
ip -n $CLI1 route add default via 10.99.1.1
ip -n $CLI2 route add default via 10.99.2.1
echo_udp $NET $INTERNET 4444
settle

server_restored() {
	server_snapshot >"$D/server.after"
	same_file "$D/server.before" "$D/server.after"
}
# restart_server <server_conf arguments...>: waits until both clients are back.
restart_server() {
	local alice bob
	alice=$(next_reconnect alice)
	bob=$(next_reconnect bob)
	end_server TERM
	server_conf LISTEN=10.99.0.1 EGRESS=veth-out "$@"
	start_server
	need "alice is RUNNING again" wait_for 60 running alice "$alice"
	need "bob is RUNNING again" wait_for 60 running bob "$bob"
}
forwarding_is() { [ "$1" = "$(ip netns exec $SRV sysctl -n net.ipv4.ip_forward)" ]; }
echo_saw() { grep -qxF -- "$1" "$OUT/echo.log"; }
dropped_more_than() { [ "$(admin_field dropped)" -ge "$1" ]; }

section "two clients"
server_snapshot >"$D/server.before"
check "before: the server's host doesn't forward" not nping $CLI1 -c 1 -W 1 $INTERNET
server_files
new_host_key >/dev/null
server_conf LISTEN=10.99.0.1 EGRESS=veth-out
start_server
need "create_user and import alice" new_client alice $CLI1
need "create_user and import bob" new_client bob $CLI2
start_client alice
start_client bob
need "alice is RUNNING within 10 s" wait_for 10 running alice
need "bob is RUNNING within 10 s" wait_for 10 running bob
check "the server has 2 sessions" wait_for 5 sessions_are 2
alice_ip=$(client_ip alice)
bob_ip=$(client_ip bob)
check "the sessions show alice's address" same "$(session_ip alice)" "$alice_ip"
check "the sessions show bob's address" same "$(session_ip bob)" "$bob_ip"
check "the addresses differ" not test "$alice_ip" = "$bob_ip"

section "NAT"
check "alice reaches the internet" nping $CLI1 -c 3 -W 2 $INTERNET
check "bob reaches the internet" nping $CLI2 -c 3 -W 2 $INTERNET
check "the internet sees alice as the server" same "$(seen_as $CLI1 $INTERNET 4444)" $EGRESS_IP
check "the internet sees bob as the server" same "$(seen_as $CLI2 $INTERNET 4444)" $EGRESS_IP

section "spoofed packets"
# alice's own address first: it proves that send_raw's packets can arrive.
send_raw $CLI1 "$alice_ip" $INTERNET 4444 honest 1
need "a raw packet from alice's own address arrives" wait_for 5 echo_saw "$EGRESS_IP honest"
dropped=$(admin_field dropped)
send_raw $CLI1 "$bob_ip" $INTERNET 4444 spoofed 50
check "the server counts 50 packets with bob's address as dropped" \
	wait_for 5 dropped_more_than $((dropped + 50))
sleep 0.5
check "none of them reaches the internet" not grep -q spoofed "$OUT/echo.log"

section "client to client"
check "off: alice can't ping bob" not nping $CLI1 -c 2 -W 1 "$bob_ip"
restart_server CLIENT_TO_CLIENT=true
alice_ip=$(client_ip alice)
bob_ip=$(client_ip bob)
check "on: alice pings bob" nping $CLI1 -c 3 -W 2 "$bob_ip"
check "on: bob pings alice" nping $CLI2 -c 3 -W 2 "$alice_ip"

section "leases"
# The free address with the lowest number is given first. So the client that had the higher one comes
# back first: without leases it would get the other's.
first=alice second=bob
[ "${alice_ip##*.}" -gt "${bob_ip##*.}" ] || first=bob second=alice
end_client alice KILL
end_client bob KILL
need "the server drops both sessions" wait_for 60 sessions_are 0
start_client $first
need "$first is RUNNING after kill -9" wait_for 20 running $first
start_client $second
need "$second is RUNNING after kill -9" wait_for 20 running $second
check "alice has the same address as before" same "$(client_ip alice)" "$alice_ip"
check "bob has the same address as before" same "$(client_ip bob)" "$bob_ip"

section "kick and delete_user"
key=$(awk '/ name=alice( |$)/ { print $2 }' "$D/clients/authorized_clients")
next=$(next_reconnect alice)
mark alice
check "kick alice" admin kick "$key"
check "alice logs REVOKED" wait_for 5 logged alice REVOKED
need "alice reconnects" wait_for 30 running alice "$next"
mark alice
check "delete_user alice" admin delete_user alice
check "alice logs REVOKED" wait_for 5 logged alice REVOKED
need "alice's client stops by itself" client_exit alice 60
check "exit code 1" same "$RC" 1
check "alice fails authentication" logged alice AUTH_FAILED
check "bob isn't affected" nping $CLI2 -c 3 -W 2 $INTERNET

section "shutdown restores the server's host"
check "forwarding is on while it runs" forwarding_is 1
check "shutdown" admin shutdown
need "the server stops" wait_exit "$SERVER_PID" 10
SERVER_PID=
check "exit code 0" same "$RC" 0
check "forwarding, firewall and links are as before" server_restored

section "the server crashes: --cleanup"
start_server
end_server KILL
check "kill -9 leaves forwarding on" forwarding_is 1
check "kill -9 leaves the NAT table" has_nft_table $SRV $NAT_TABLE
ip netns exec $SRV "$BUILD/server/vpn-server" --cleanup -c "$D/server.conf" >>"$OUT/server.log" 2>&1
check "--cleanup: exit code 0" same $? 0
check "vpns0 is gone" not has_link $SRV vpns0
check "forwarding, firewall and links are as before" server_restored

section "SIGTERM while the server is down"
end_client bob TERM
check "bob stops with exit code 0" same "$RC" 0
