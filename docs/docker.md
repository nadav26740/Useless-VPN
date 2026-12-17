# Docker (server)

The `Dockerfile` builds a server-only image in an Ubuntu 24.04 image (g++ 13), so the host's own compiler doesn't matter. Build it on the server:

```sh
docker build -t useless-vpn .                       # add --build-arg JOBS=1 on a 1 GB machine
```

Run it:

```sh
docker run -d --name vpn-server --restart unless-stopped \
	--cap-add NET_ADMIN --device /dev/net/tun \
	--security-opt systempaths=unconfined \
	-p 443:443/tcp -p 52550:52550/udp \
	-e VPN_PUBLIC_ADDRESS=203.0.113.10 \
	-v vpnserver-etc:/etc/vpnserver -v vpnserver-state:/var/lib/vpnserver \
	useless-vpn -v
```

- `VPN_PUBLIC_ADDRESS` is the host's public IPv4. On the first start the container writes `/etc/vpnserver/server.conf` with it, and creates the host key and the client files. Edit the config in the `vpnserver-etc` volume later if you need other settings.
- `NET_ADMIN` and `/dev/net/tun` let the server create its tunnel and nftables rules in the container's network namespace.
- `systempaths=unconfined` makes `/proc/sys` writable. The server sets `net.ipv4.ip_forward` itself, and Docker mounts `/proc/sys` read-only by default. The setting only affects the container's own network namespace.
- The host kernel must have `nf_tables` and `tun` available (`sudo modprobe nf_tables tun`). A container can't load kernel modules.

Manage users from the host:

```sh
docker exec vpn-server vpnserverctl create_user alice
docker cp vpn-server:/etc/vpnserver/clients/bundles/alice.bundle .
docker exec vpn-server rm /etc/vpnserver/clients/bundles/alice.bundle
docker logs -f vpn-server
```

The image is for the server only: it holds `vpn-server` and `vpnserverctl`. Run the client and `vpnctl` on the client machine, as the [Client guide](client.md) explains.
