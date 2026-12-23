# Docker (server)

The `Dockerfile` builds a server-only image on Ubuntu 26.04 (OpenSSL 3.5), so the host's own compiler doesn't matter. The image itself has no Linux distribution in it, only `vpn-server`, `vpnserverctl`, the libraries they load and [busybox](https://busybox.net/) for the start script. It takes about 21 MB. Run the client and `vpnctl` on the client machine, as the [Client guide](client.md) explains.

## 1. Build the image

Every version tag also publishes the image as `ghcr.io/nadav26740/useless-vpn:<version>` (and `:latest`). Versions after 0.9.6 are for `linux/amd64` and `linux/arm64`, and `docker pull` takes the one for the machine's CPU. Up to 0.9.6 there is only `linux/amd64`. GitHub makes a new package private, so the repo owner must set it to public once (the package's settings on GitHub) before others can pull it. To use it instead of building, `docker pull ghcr.io/nadav26740/useless-vpn:latest` and run that name wherever this guide says `useless-vpn`.

### On the server itself

```sh
docker build -t useless-vpn .                       # add --build-arg JOBS=1 on a 1 GB machine
```

### On another machine, then copy it over

The image must match the server's CPU. Check it on the server with `uname -m`: `x86_64` needs `linux/amd64`, `aarch64` (for example AWS Graviton) needs `linux/arm64`.

```sh
# On the build machine
docker buildx build --platform linux/amd64 -t useless-vpn --load .
docker save useless-vpn | gzip > useless-vpn.tar.gz
scp useless-vpn.tar.gz user@server:

# On the server
gunzip -c useless-vpn.tar.gz | docker load
```

Building for another CPU (for example `linux/arm64` on an x86 laptop) runs the compiler under QEMU. Install it once with `docker run --privileged --rm tonistiigi/binfmt --install arm64`. It works, but the build is many times slower than building on the server.

### From a GitHub Release

Every version tag also attaches the images to its GitHub Release, as `useless-vpn-server-v<version>-docker-amd64.tar.gz` and, after 0.9.6, `-docker-arm64.tar.gz`. They are the same images as on ghcr.io. Download the one for the server's CPU and its `.sha256` file, then (for `arm64`, change the names):

```sh
sha256sum -c useless-vpn-server-v<version>-docker-amd64.tar.gz.sha256
docker load -i useless-vpn-server-v<version>-docker-amd64.tar.gz    # tags useless-vpn:<version> and useless-vpn:latest
```

To make the same files yourself, run `docker/release-image.sh [amd64|arm64] [JOBS]` from a clean checkout of the release commit. It writes them to `dist/`.

## 2. Prepare the host

- The host kernel needs `nf_tables` and `tun`. A container can't load kernel modules, so load them on the host and keep them loaded after a reboot:

  ```sh
  sudo modprobe -a nf_tables tun
  printf 'nf_tables\ntun\n' | sudo tee /etc/modules-load.d/useless-vpn.conf
  ```

- Open TCP 443 and UDP 52550 to the clients in every firewall in front of the host. On AWS EC2 that is the instance's security group.
- Nothing else on the host may listen on TCP 443.

## 3. Run it

```sh
docker run -d --name vpn-server --restart unless-stopped \
	--cap-add NET_ADMIN --device /dev/net/tun \
	--sysctl net.ipv4.ip_forward=1 \
	-p 443:443/tcp -p 52550:52550/udp \
	-e VPN_PUBLIC_ADDRESS=203.0.113.10 \
	-v vpnserver-etc:/etc/vpnserver -v vpnserver-state:/var/lib/vpnserver \
	--log-opt max-size=10m --log-opt max-file=3 \
	useless-vpn
```

- `VPN_PUBLIC_ADDRESS` is the IPv4 that clients connect to. On EC2 it is the instance's public IPv4 or Elastic IP, not its private address. Use an Elastic IP: a plain public IP changes when the instance stops, and every user bundle holds the address. On the first start the container writes `/etc/vpnserver/server.conf` with it, and creates the host key and the client files. Later starts keep them.
- Keep the host ports equal to `tcp_port` and `udp_port` in `server.conf` (443 and 52550 by default). The bundles tell clients to use those ports.
- `NET_ADMIN` and `/dev/net/tun` let the server create its tunnel and nftables rules in the container's network namespace.
- `--sysctl net.ipv4.ip_forward=1` turns on forwarding in the container's own network namespace, not on the host. The server can't do it there itself, because Docker keeps `/proc/sys` read-only. With `ipv6_enabled = true` in `server.conf`, also add `--sysctl net.ipv6.conf.all.forwarding=1`.
- Up to version 0.5.0 the server needed `--security-opt systempaths=unconfined` instead, and on hosts with AppArmor (Ubuntu, Debian) also `--security-opt apparmor=unconfined`: without it, it stopped with `can't write /proc/sys/net/ipv4/ip_forward`. Neither is needed any more. Leave them out.
- Add `-v` after `useless-vpn` for debug logging on the first run.

To change other settings, edit the config in the volume and restart:

```sh
docker cp vpn-server:/etc/vpnserver/server.conf .
nano server.conf
docker cp server.conf vpn-server:/etc/vpnserver/server.conf
docker restart vpn-server
```

## 4. Manage users

```sh
docker exec vpn-server vpnserverctl create_user alice
docker cp vpn-server:/etc/vpnserver/clients/bundles/alice.bundle .
docker exec vpn-server rm /etc/vpnserver/clients/bundles/alice.bundle
docker exec vpn-server vpnserverctl status
docker logs -f vpn-server
```

For a look inside, `docker exec -it vpn-server sh` starts a small shell with `ls`, `cat`, `grep`, `ps`, `vi`, `tar` and a few more. Other busybox commands need its name in front, for example `busybox ip addr`.

## 5. Update to a new image

`docker exec vpn-server vpn-server --version` prints the running version. Version 0.9.6 and older don't know the option and print their usage instead.

The users, the host key and the config live in the `vpnserver-etc` volume, so a new container keeps them:

```sh
docker stop vpn-server && docker rm vpn-server
# load or build the new image, then run the same `docker run` as above
```

Do this now and then even without a new version of the VPN. The image has no package manager, so security fixes for OpenSSL and the other libraries arrive only with a newly built image. When you build it yourself, `docker build --pull --no-cache -t useless-vpn .` takes the latest packages. Image scanners find the packages and their versions in `/var/lib/dpkg/status.d`.

Volumes from version 0.5.0 work as they are, with the new `docker run` command. Stop the old container with `docker stop`. If it was killed instead and the new one ends with `can't write /proc/sys/net/ipv4/ip_forward`, run it once with the two old `--security-opt` options from section 3, so that it can clean up.

Keep a copy of the volume. Losing the host key means every user needs a new bundle:

```sh
docker run --rm -v vpnserver-etc:/etc/vpnserver -v "$PWD":/backup ubuntu:24.04 \
	tar czf /backup/vpnserver-etc.tar.gz -C /etc vpnserver
```
