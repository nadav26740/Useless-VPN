# Try it on one machine

You can run a server and a client on one Linux host. The host runs `vpn-server`, and `vpn-client` runs in its own network namespace, joined to the host by a virtual cable (a veth pair). The namespace is needed because the client's routes would otherwise capture the traffic it sends to the server.

Everything here needs root. The server turns on IP forwarding and adds a NAT table on the host while it runs, and removes them when it stops.

```
 host (vpn-server)                         namespace vpn-cli (vpn-client)
 veth-host 10.99.0.1  <---- veth ---->     veth-cli 10.99.0.2
 vpns0     10.8.0.1   <---- tunnel --->    tun0     10.8.0.x
 default route -> internet
```

## 1. Make the namespace

```sh
sudo ip netns add vpn-cli
sudo ip link add veth-host type veth peer name veth-cli
sudo ip link set veth-cli netns vpn-cli
sudo ip addr add 10.99.0.1/24 dev veth-host
sudo ip link set veth-host up
sudo ip netns exec vpn-cli ip link set lo up
sudo ip netns exec vpn-cli ip addr add 10.99.0.2/24 dev veth-cli
sudo ip netns exec vpn-cli ip link set veth-cli up
sudo ip netns exec vpn-cli ip route add default via 10.99.0.1   # the client needs a default route
sudo ip netns exec vpn-cli ping -c 1 10.99.0.1                  # the cable works
```

## 2. Start the server

Keep all its files in one folder. The server drops to the user `nobody` here, so `nobody` owns the user folder.

```sh
D=/tmp/uvpn-demo
sudo mkdir -p $D/clients/bundles
sudo vpnctl keygen $D/host_key
sudo touch $D/clients/authorized_clients
sudo chown -R nobody: $D/clients
sudo chmod 700 $D/clients $D/clients/bundles
sudo chmod 600 $D/clients/authorized_clients

sudo tee $D/server.conf >/dev/null <<EOF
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
egress_interface =
dns_servers =
allow_client_to_client = false
[limits]
handshakes_in_progress = 16
handshakes_per_ip = 5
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
EOF

sudo vpn-server -c $D/server.conf          # leave it running in this terminal
```

`dns_servers` is empty on purpose. Inside a namespace started with `ip netns exec`, `/etc/resolv.conf` is still the host's file, and a client that sets DNS would rewrite it.

If the host's firewall drops incoming traffic, allow TCP 4443 and UDP 45550 on `veth-host`.

## 3. Add a user and import the bundle

In a second terminal:

```sh
D=/tmp/uvpn-demo
sudo vpnserverctl -s $D/admin.sock create_user demo
sudo mkdir -p $D/client /var/lib/vpnclient
sudo vpnctl import $D/clients/bundles/demo.bundle --dir $D/client
```

## 4. Connect

```sh
sudo ip netns exec vpn-cli vpn-client -c $D/client/client.conf -v
```

The client runs in the namespace. Its socket and state file use the normal paths (`/run/vpnclient`, `/var/lib/vpnclient`), so don't run another `vpn-client` on this host at the same time.

## 5. Look around

In a third terminal:

```sh
sudo vpnctl status                                   # state=RUNNING ...
sudo ip netns exec vpn-cli ping -c 3 10.8.0.1        # the server's tunnel address
sudo ip netns exec vpn-cli ping -c 3 1.1.1.1         # the internet, through the server's NAT
sudo ip netns exec vpn-cli ip route                  # 0.0.0.0/1 and 128.0.0.0/1 via tun0
sudo vpnserverctl -s /tmp/uvpn-demo/admin.sock sessions
sudo vpnctl set tunnel.kill_switch true              # then stop the server and see traffic blocked
```

`vpnctl` needs no `ip netns exec`: the control socket is a file, and files are shared with the namespace. Use IP addresses for tests in the namespace, because the host's DNS setup may not work from there (for example systemd-resolved on 127.0.0.53).

## 6. Clean up

Stop the client and the server with Ctrl+C. Each removes what it changed. Then:

```sh
sudo ip netns del vpn-cli          # also deletes the veth pair
sudo rm -rf /tmp/uvpn-demo /var/lib/vpnclient
```

## Without root

A Debug build has a server test mode that needs no root: `vpn-server --no-root --no-tun` creates no tunnel and only answers pings to its own tunnel address ([`SRD/docs/07-test-server.md`](../SRD/docs/07-test-server.md)). The client has no such mode, so a real tunnel always needs root.
