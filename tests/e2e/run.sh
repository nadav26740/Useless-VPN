#!/usr/bin/env bash
# End-to-end test of the client against the real server (SRD/docs/08-testing.md §3).
#
#   sudo tests/e2e/run.sh [build folder]     (default: build)
#
# vpn-cli (10.99.0.2) --- veth --- vpn-srv (10.99.0.1, vpn-server)
set -u
cd "$(dirname -- "$0")/../.." || exit 1
. tests/e2e/lib.sh

CLI=vpn-cli
KILL_SWITCH=vpnclient_killswitch
DNS_SERVER=192.0.2.53 # reserved for documentation: nothing can answer there

begin $SRV $CLI
veth $SRV veth-srv 10.99.0.1/24 $CLI veth-cli 10.99.0.2/24
ip -n $CLI route add default via 10.99.0.1
listen_tcp $SRV 10.99.0.1 80
settle

# restored <name>: compares the client's namespace and /etc with the snapshot.
restored() {
	client_snapshot "$1" >"$D/$1.after"
	same_file "$D/$1.before" "$D/$1.after"
}
has_def1() { has_route $CLI -4 '^0\.0\.0\.0/1 dev tun0' && has_route $CLI -4 '^128\.0\.0\.0/1 dev tun0'; }
uses_vpn_dns() { grep -qx "nameserver $DNS_SERVER" "$D/$1-etc/resolv.conf"; }
udp_and_tunnel() { field_is "$1" transport "$2" && nping $CLI -c 3 -W 2 10.8.0.1; }
# counted <name>: status counts bytes both ways and says since when it is RUNNING.
counted() {
	[ "$(field "$1" rx_bytes)" -gt 0 ] && [ "$(field "$1" tx_bytes)" -gt 0 ] &&
		grep -qE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' <<<"$(field "$1" since)"
}

section "connect with a bundle"
server_files
new_host_key >/dev/null
server_conf IPV6=true DNS=$DNS_SERVER
start_server
need "create_user and import" new_client alice $CLI
client_snapshot alice >"$D/alice.before"
start_client alice
need "RUNNING within 10 s" wait_for 10 running alice
check "no fingerprint question" not logged alice "is not in known_hosts"
check "IPv4 through the tunnel" nping $CLI -c 3 -W 2 10.8.0.1
check "IPv6 through the tunnel" nping $CLI -6 -c 3 -W 2 fd00:8::1
check "status counts bytes and has since" counted alice
check "the def1 routes" has_def1
check "the route to the server" has_route $CLI -4 '^10\.99\.0\.1 via 10\.99\.0\.1 dev veth-cli'
check "resolv.conf has the pushed DNS server" uses_vpn_dns alice

section "transport"
check "data starts over UDP" udp_and_tunnel alice udp
check "udp_enabled = false" ctl alice set tunnel.udp_enabled false
check "the tunnel works over TCP" udp_and_tunnel alice tcp
check "udp_enabled = true" ctl alice set tunnel.udp_enabled true
check "the tunnel works over UDP again" udp_and_tunnel alice udp

section "the server crashes"
ctl alice watch >"$OUT/watch.log" &
HELPERS+=($!)
sleep 0.3 # the subscription
next=$(next_reconnect alice)
end_server KILL
check "EVENT reconnect" wait_for 10 grep -qE '^reconnect [0-9]+ ' "$OUT/watch.log"
check "without the kill switch tun0 goes away" wait_for 5 not has_link $CLI tun0
start_server
check "the server cleans up after the crash" logged server "recovered from previous crash"
need "RUNNING again" wait_for 60 running alice "$next"
check "the tunnel works again" nping $CLI -c 3 -W 2 10.8.0.1

section "the kill switch"
check "before: 10.99.0.1:80 is reachable outside the tunnel" tcp_open $CLI 10.99.0.1 80
check "kill_switch = true" ctl alice set tunnel.kill_switch true
check "the tunnel still works" nping $CLI -c 3 -W 2 10.8.0.1
next=$(next_reconnect alice)
end_server KILL
check "the client notices" wait_for 10 not running alice
check "server down: TCP to 10.99.0.1:80 is blocked" not tcp_open $CLI 10.99.0.1 80
check "server down: ping to 10.99.0.1 is blocked" not nping $CLI -c 1 -W 1 10.99.0.1
check "server down: the def1 routes stay on tun0" has_def1
start_server
need "RUNNING again through the kill switch" wait_for 60 running alice "$next"
check "the tunnel works again" nping $CLI -c 3 -W 2 10.8.0.1
check "kill_switch = false" ctl alice set tunnel.kill_switch false
check "after: 10.99.0.1:80 is reachable again" tcp_open $CLI 10.99.0.1 80
check "kill_switch = true for the next sections" ctl alice set tunnel.kill_switch true

section "SIGTERM restores the network"
end_client alice TERM
check "exit code 0" same "$RC" 0
check "routes, firewall and resolv.conf are as before" restored alice

section "the client crashes"
start_client alice
need "RUNNING" wait_for 10 running alice
check "the kill switch is on" has_nft_table $CLI $KILL_SWITCH
end_client alice KILL
check "kill -9 leaves the kill switch on" has_nft_table $CLI $KILL_SWITCH
check "kill -9 leaves the VPN's resolv.conf" uses_vpn_dns alice
start_client alice
need "RUNNING after the crash" wait_for 20 running alice
check "the next start replays the state file" logged alice "recovered from previous crash"
check "the tunnel works" nping $CLI -c 3 -W 2 10.8.0.1
end_client alice TERM
check "exit code 0" same "$RC" 0
check "routes, firewall and resolv.conf are as before" restored alice

section "the server's host key changes"
start_client alice
need "RUNNING" wait_for 10 running alice
end_server TERM
check "the server stops with exit code 0" same "$RC" 0
host_key=$(new_host_key) || exit 1
server_conf IPV6=false DNS=$DNS_SERVER
start_server
need "the client stops by itself" client_exit alice 60
check "exit code 1" same "$RC" 1
check "it says HOST KEY CHANGED, with the known key" logged alice "HOST KEY CHANGED for 10.99.0.1: known SHA256:"
check "and the key that the server presented" logged alice ", presented SHA256:"
check "routes, firewall and resolv.conf are as before" restored alice

section "a client without a bundle, resolv.conf is a link, no IPv6 in the tunnel"
CLIENT_NS[carol]=$CLI
client_etc carol
mv "$D/carol-etc/resolv.conf" "$D/carol-etc/resolv-target.conf"
ln -s resolv-target.conf "$D/carol-etc/resolv.conf"
mkdir "$D/carol"
sed "s|$D/alice|$D/carol|g; s|^kill_switch *=.*|kill_switch = false|" \
	"$D/alice/client.conf" >"$D/carol/client.conf"
key=$("$BUILD/cli/vpnctl" keygen "$D/carol/client_key") || die "can't make carol's key"
echo "$key name=carol" >>"$D/clients/authorized_clients"
check "reload takes the new key" quiet admin reload
client_snapshot carol >"$D/carol.before"
start_client carol
wait_for 5 test -S "$D/carol/control.sock" || die "the client has no control socket"
ctl carol watch >"$OUT/watch-carol.log" &
HELPERS+=($!)
fingerprint=$(python3 -I -c 'import base64, hashlib, sys
digest = hashlib.sha256(base64.b64decode(sys.argv[1])).digest()
print("SHA256:" + base64.b64encode(digest).decode().rstrip("="))' "${host_key#* }")
need "it asks about the server's real fingerprint" \
	wait_for 10 grep -qxF "fingerprint 10.99.0.1 $fingerprint" "$OUT/watch-carol.log"
check "no tunnel before the answer" not has_link $CLI tun0
check "fingerprint accept" ctl carol fingerprint accept
need "RUNNING" wait_for 10 running carol
check "known_hosts has the key" grep -qxF "10.99.0.1 $host_key" "$D/carol/known_hosts"
check "the tunnel works" nping $CLI -c 3 -W 2 10.8.0.1
check "resolv.conf has the pushed DNS server" uses_vpn_dns carol
check "IPv6 is blocked: ::/1" has_route $CLI -6 '^unreachable ::/1 '
check "IPv6 is blocked: 8000::/1" has_route $CLI -6 '^unreachable 8000::/1 '
check "disconnect" ctl carol disconnect
need "the client stops" client_exit carol 15
check "exit code 0" same "$RC" 0
check "routes, firewall and the resolv.conf link are as before" restored carol

end_server TERM
check "the server stops with exit code 0" same "$RC" 0
