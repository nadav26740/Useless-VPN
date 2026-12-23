<!-- Improved compatibility of back to top link: See: https://github.com/othneildrew/Best-README-Template/pull/73 -->
<a id="readme-top"></a>



<!-- PROJECT TITLE AND SHIELDS -->
<div align="center">

# Useless VPN

[![CI](https://github.com/nadav26740/Useless-VPN/actions/workflows/ci.yml/badge.svg)](https://github.com/nadav26740/Useless-VPN/actions/workflows/ci.yml)
[![Fuzz](https://github.com/nadav26740/Useless-VPN/actions/workflows/fuzz.yml/badge.svg)](https://github.com/nadav26740/Useless-VPN/actions/workflows/fuzz.yml)
<!--
[![Contributors][contributors-shield]][contributors-url]
[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![License][license-shield]][license-url]
-->
  <p align="center">
    A Linux VPN in C++20 with its own authenticated protocol: SSH-style host keys, a TLS 1.3 login and AES-256-GCM over TCP or UDP.
    <br />
    <a href="docs/README.md"><strong>Explore the docs »</strong></a>
    <br />
    <br />
    <a href="docs/try-locally.md">Try it on one machine</a>
    &middot;
    <a href="https://github.com/nadav26740/Useless-VPN/issues/new?labels=bug">Report Bug</a>
    &middot;
    <a href="https://github.com/nadav26740/Useless-VPN/issues/new?labels=enhancement">Request Feature</a>
  </p>
</div>



<!-- TABLE OF CONTENTS -->
<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
      <ul>
        <li><a href="#built-with">Built With</a></li>
      </ul>
    </li>
    <li>
      <a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#requirements">Requirements</a></li>
        <li><a href="#prerequisites">Prerequisites</a></li>
        <li><a href="#installation">Installation</a></li>
        <li><a href="#run-the-server-with-docker">Run the server with Docker</a></li>
      </ul>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
    <li><a href="#contact">Contact</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>



<!-- ABOUT THE PROJECT -->
## About The Project

```console
$ sudo vpnserverctl create_user alice
bundle=/etc/vpnserver/clients/bundles/alice.bundle fingerprint=SHA256:...

$ sudo vpnctl import alice.bundle && sudo vpn-client
$ sudo vpnctl status
state=RUNNING
transport=udp
tun_ip=10.8.0.2/24
tun_ip6=none
server=203.0.113.10
rx_packets=812
tx_packets=790
dropped=0
reconnects=0
rx_bytes=1045210
tx_bytes=98312
since=2026-12-18T09:30:05Z
protocol=3
server_version=0.9.6
key_exchange=x25519mlkem768
```

Useless VPN is a client and a server for Linux. The server assigns tunnel addresses (IPv4, optional IPv6), pushes DNS, and NATs client traffic to the internet. The client routes all traffic through the tunnel and undoes every change when it stops.

* **Simple user setup.** `vpnserverctl create_user` makes one bundle file, and `vpnctl import` turns it into a working client.
* **Both ends authenticated.** The client pins the server's host key, like SSH. The server accepts only the Ed25519 keys listed in `authorized_clients`.
* **Modern crypto.** A TLS 1.3 login with forward secrecy, then AES-256-GCM, with keys renewed every 5 minutes on UDP. With OpenSSL 3.5 or later on both sides the login also uses post-quantum key exchange (X25519MLKEM768), so traffic recorded today stays secret from a later quantum computer.
* **Old and new versions work together.** Client and server agree on the protocol version at login, so you can upgrade them in any order. Version 0.5.0 still works with the newest one.
* **No leaks.** IPv6 goes through the tunnel or is blocked, and an optional kill switch blocks everything else, also while reconnecting.
* **Clean hosts.** Both programs record each network change before making it, and undo it on exit or after a crash.
* **Scriptable.** Both programs have a line-based control socket and a command-line tool (`vpnctl`, `vpnserverctl`). `vpnctl --format=json` prints every answer and event as one JSON object per line.

| Part | Binary | Status |
|---|---|---|
| Client | `vpn-client` | Implemented, tested as root |
| Client control tool | `vpnctl` | Implemented |
| Server (about 100 clients, max 250) | `vpn-server` | Implemented, tested as root |
| Server admin tool | `vpnserverctl` | Implemented |
| Server Docker image (x86_64, and ARM64 after 0.9.6) | [`ghcr.io/nadav26740/useless-vpn`](docs/docker.md) | Published with every release |
| Desktop GUI | [Useless-VPN-GUI](https://github.com/nadav26740/Useless-VPN-GUI) (separate repo) | In progress |

> **Status:** the unit, root and end-to-end tests pass, and every pull request runs them all in CI. The VPN also ran over the internet, with a client at home and the server on AWS EC2. There the UDP tunnel was still much slower than the TCP one (about 120 against 700 Mbit/s), which is [being looked into](SRD/TODO.md). If something fails, run with `-v` and keep the log.

<p align="right">(<a href="#readme-top">back to top</a>)</p>



### Built With

<div align="center">

[![C++20][Cpp-shield]][Cpp-url]
[![CMake][CMake-shield]][CMake-url]
[![OpenSSL][OpenSSL-shield]][OpenSSL-url]
[![Linux][Linux-shield]][Linux-url]

</div>

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- GETTING STARTED -->
## Getting Started

Useless VPN runs on Linux only. Build it from source on both the server and the client machine, or use the prebuilt files below.

### Requirements

**To run it**

| | Client | Server |
|---|---|---|
| System | Linux | Linux |
| Kernel | The TUN driver (`/dev/net/tun`) and nftables, standard on current distributions | The same. The server turns on IP forwarding itself and undoes it when it stops |
| Faster paths (optional) | Linux 5.0 for UDP GSO/GRO on the UDP socket, Linux 6.2 for UDP offloads on `tun0`. Older kernels work: the client falls back and logs a warning | The same, on `vpns0` |
| Privileges | Root, or `CAP_NET_ADMIN` (with a writable `/etc/resolv.conf` when it sets DNS) | Starts as root, then drops to `process.user` and keeps only `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` |
| Network | Reach the server on TCP 443. UDP 52550 is faster; without it the tunnel stays on TCP | A public IPv4 address, with TCP 443 and UDP 52550 open. IPv6 for clients is optional |
| Start without a password (optional, for the GUI) | polkit 0.106 or later and the group `vpnusers` ([Install](docs/install.md#start-the-client-without-a-password-polkit-for-the-gui)) | |

**To build it**

| What | Minimum |
|---|---|
| C++ compiler | g++ 13 or clang 17 (they need `<format>`) |
| Build tools | CMake 3.20, pkg-config, make |
| Libraries, with their development packages | libuv 1.44, OpenSSL 3.0 (3.5 for post-quantum key exchange), libmnl 1.0.4, libnftables 1.0 |

No other libraries are needed. CI builds on Ubuntu 24.04 (g++ 13 and clang 18), the oldest toolchain the project supports.

**To run the tests (optional)**

| Tests | Need |
|---|---|
| Unit, integration, install and load tests (`ctest`) | Nothing more. No root: the few tests that need it skip themselves |
| End to end (`tests/e2e`) | Root, network namespaces, `iproute2`, `nftables`, `ping`, `python3`, `unshare` |
| Old and new versions together (`tests/compat`) | A build of the old release: `tests/compat/build_old.sh` makes it from its git tag |
| Server image (`tests/docker`) | Docker |
| Login models | ProVerif; skipped when it isn't installed |
| Fuzzing | clang with libFuzzer |
| clang-tidy target | `clang-tidy` and `run-clang-tidy` |

**Prebuilt files.** The tarball of a [GitHub Release](https://github.com/nadav26740/Useless-VPN/releases) is built for Ubuntu 24.04 on x86_64 and needs only the runtime libraries: `sudo apt install libuv1t64 libssl3t64 libmnl0 libnftables1`. The server image on ghcr.io needs Docker on an x86_64 host, or on ARM64 for versions after 0.9.6 ([Docker](docs/docker.md)).

### Prerequisites

Install the build requirements above.

Debian / Ubuntu:
```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libssl-dev libmnl-dev libnftables-dev
```

Fedora:
```sh
sudo dnf install gcc-c++ make cmake pkgconf libuv-devel openssl-devel libmnl-devel nftables-devel
```

Amazon Linux 2023, RHEL 9 and similar ship g++ 11, which is too old: see [Install](docs/install.md#1-prerequisites) for a newer compiler, or build the server in Docker ([Docker](docs/docker.md)).

### Installation

1. Clone the repo
   ```sh
   git clone https://github.com/nadav26740/Useless-VPN.git
   cd Useless-VPN
   ```
2. Build
   ```sh
   cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
   cmake --build build-release -j
   ```
3. Install `vpn-server`, `vpnserverctl`, `vpn-client` and `vpnctl` to `/usr/local/bin`, the systemd units to `/usr/local/lib/systemd/system`, and the polkit rule `50-useless-vpn.rules` to `/usr/share/polkit-1/rules.d`
   ```sh
   sudo cmake --install build-release
   ```

The [install guide](docs/install.md) covers the tests, the systemd units and uninstalling.

### Run the server with Docker

The server image needs its settings on the command line. A plain `docker run <image>` stops with `server.conf doesn't exist and VPN_PUBLIC_ADDRESS isn't set`.

1. Load the kernel modules on the host. In its firewall, open TCP 443 and UDP 52550.

   ```sh
   sudo modprobe -a nf_tables tun
   ```

2. **Updating?** Check that your volumes `vpnserver-etc` and `vpnserver-state` are there, then remove the old container. That keeps the volumes, with your config, users and server key.

   ```sh
   sudo docker volume ls
   sudo docker stop vpn-server && sudo docker rm vpn-server
   ```

   If you gave the volumes other names, use those in step 3. With an empty volume the server makes a new key, and every client refuses it with `HOST KEY CHANGED`.

3. Start the server. Replace `<VPN Public IP>` with the IPv4 address that clients connect to, and `<image>` with the image's name or ID.

   ```sh
   sudo docker run -d --name vpn-server --restart unless-stopped \
     --cap-add NET_ADMIN --device /dev/net/tun \
     --sysctl net.ipv4.ip_forward=1 \
     -p 443:443/tcp -p 52550:52550/udp \
     -e VPN_PUBLIC_ADDRESS=<VPN Public IP> \
     -v vpnserver-etc:/etc/vpnserver -v vpnserver-state:/var/lib/vpnserver \
     --log-opt max-size=10m --log-opt max-file=3 \
     <image>
   ```

   Add `-v` after the image for a detailed log.

4. Check it. `status` should say `state=RUNNING`.

   ```sh
   sudo docker logs vpn-server
   sudo docker exec vpn-server vpnserverctl status
   sudo docker exec vpn-server vpnserverctl list_users
   ```

[Docker](docs/docker.md) explains each option, how to get the image, how to add users and how to back up the volume.

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- USAGE EXAMPLES -->
## Usage

**On the server**, set up the files once, then start it:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin vpnserver
sudo mkdir -p /etc/vpnserver/clients/bundles /var/lib/vpnserver
sudo vpnctl keygen /etc/vpnserver/host_key
sudo touch /etc/vpnserver/clients/authorized_clients
sudo chown -R vpnserver: /etc/vpnserver/clients
sudo chmod 700 /etc/vpnserver/clients /etc/vpnserver/clients/bundles
sudo chmod 600 /etc/vpnserver/clients/authorized_clients
sudo cp config/server.conf.example /etc/vpnserver/server.conf
sudoedit /etc/vpnserver/server.conf        # set public_address to this machine's IPv4
sudo vpn-server -v                         # stays in the foreground
```

Open TCP 443 and UDP 52550 in the server's firewall. In a second terminal, add a user:

```sh
sudo vpnserverctl create_user alice        # prints bundle=/etc/vpnserver/clients/bundles/alice.bundle
```

Copy `alice.bundle` to the client over a secure channel (for example scp), then delete it on the server.

**On the client**, import the bundle and connect:

```sh
sudo mkdir -p /etc/vpnclient /var/lib/vpnclient
sudo vpnctl import alice.bundle
sudo vpn-client -v                         # stays in the foreground
```

Control it from a second terminal:

```sh
sudo vpnctl status
sudo vpnctl watch                          # live events until Ctrl+C
sudo vpnctl get                            # every setting, one key=value per line
sudo vpnctl set tunnel.kill_switch true
sudo vpnctl disconnect                     # or Ctrl+C in the vpn-client terminal
```

To start the client without a password (as the GUI does), add your user to the group `vpnusers`. The installed polkit rule then lets you run exactly `pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf`, with or without `-v`; anything else still asks for the admin password. Set `control_socket_group = vpnusers` under `[paths]` in `client.conf` to use `vpnctl` without `sudo` as well. See [Install](docs/install.md#start-the-client-without-a-password-polkit-for-the-gui) for why the rule lives in `/usr/share/polkit-1/rules.d`.

```sh
sudo groupadd --system vpnusers
sudo usermod -aG vpnusers "$USER"          # then log out and in again
pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf -v   # no password prompt
```

For scripts and the GUI, `--format=json` prints one JSON object per line, errors included:

```console
$ sudo vpnctl --format=json status
{"state":"RUNNING","transport":"udp","tun_ip":"10.8.0.2/24","tun_ip6":null,"server":"203.0.113.10","rx_packets":812,"tx_packets":790,"dropped":0,"reconnects":0,"rx_bytes":1045210,"tx_bytes":98312,"since":"2026-12-18T09:30:05Z","protocol":3,"server_version":"0.9.6","key_exchange":"x25519mlkem768"}
$ sudo vpnctl --format=json get tunnel.kill_switch
{"key":"tunnel.kill_switch","value":"true"}
$ vpnctl --format=json status              # without sudo, on a root-only socket
{"error":"no_access","text":"can't connect to /run/vpnclient/control.sock: Permission denied"}
```

_For more, see the documentation:_

| Guide | |
|---|---|
| [Server guide](docs/server.md) | `server.conf`, users, `vpnserverctl`, systemd, firewall |
| [Client guide](docs/client.md) | bundles, `vpnctl`, settings, kill switch, DNS, setup without a bundle |
| [Docker (server)](docs/docker.md) | build and run the server in a container |
| [Try it on one machine](docs/try-locally.md) | server and client on one host, with a network namespace |
| [Troubleshooting](docs/troubleshooting.md) | when something fails, and cleaning up after a crash |
| [Performance](docs/performance-estimations.md) | measured speed, compared with WireGuard and OpenVPN |
| [Security](SECURITY.md) | what is protected, what isn't, how to report a problem |
| [Design (SRD)](SRD/docs/00-overview.md) | architecture, the wire protocol and the plan |

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- ROADMAP -->
## Roadmap

- [x] Shared library: protocol, crypto, TLS 1.3 login, codecs
- [x] OS access: TUN, netlink routes, nftables, sysctl, crash-safe state file
- [x] Server and client engines, fuzzing, threat model and ProVerif login model
- [x] Programs: `vpn-server`, `vpnserverctl`, `vpn-client`, `vpnctl`
- [x] Full tests
    - [x] Loopback test without root
    - [x] End-to-end tests in network namespaces, systemd install rules
    - [x] 100-client load test
- [x] CI and releases with GitHub Actions: builds, tests (root and end to end included), clang-tidy and fuzzing on every pull request; binaries and the server image on every version tag
- [x] Faster data path: TCP and UDP offloads on the TUN devices and the UDP sockets
- [ ] UDP tunnel as fast as the TCP one on real internet links
- [x] Version negotiation, so old and new programs work together
- [ ] Post-quantum cryptography
    - [x] Hybrid TLS key exchange (`X25519MLKEM768`), with OpenSSL 3.5 or later on both sides
    - [ ] Hybrid UDP rekey (X25519 + ML-KEM-768)
    - [ ] Post-quantum host and client keys (ML-DSA)
- [x] Core changes for the GUI
    - [x] `vpnctl status` shows bytes in and out and since when it is connected
    - [x] `vpnctl --format=json`, and `vpnctl get` without a key
    - [x] A polkit rule so that members of `vpnusers` can start the client without a password
    - [x] `logging.file` changes only by a restart, so nobody on the control socket can choose a file for root to write
- [ ] Desktop GUI, in its own repo: [Useless-VPN-GUI](https://github.com/nadav26740/Useless-VPN-GUI)

The detailed plan is in [`SRD/TODO.md`](SRD/TODO.md). See the [open issues](https://github.com/nadav26740/Useless-VPN/issues) for proposed features and known issues.

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- CONTRIBUTING -->
## Contributing

Contributions are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) explains how to report a bug, which changes need an issue first, how to build and test, and the code style. In short:

1. Open an [issue](https://github.com/nadav26740/Useless-VPN/issues/new/choose) first for a change to the protocol, a public interface or the dependencies
2. Fork the project and create a branch from `main`
3. Build in Debug and run the tests and clang-tidy:
   ```sh
   cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug     # ASan and UBSan on
   cmake --build build -j
   ctest --test-dir build --output-on-failure
   cmake --build build --target tidy
   ```
4. Open a pull request and fill in its checklist

GitHub Actions runs the same checks on every pull request, plus the root and end-to-end tests, the old and new versions together, the server image and the fuzz targets ([`SRD/docs/08-testing.md`](SRD/docs/08-testing.md) §6). A push runs only the jobs that its changes can affect. A pull request should be green there too.

The coding rules are in [`SRD/docs/06-build-and-conventions.md`](SRD/docs/06-build-and-conventions.md). The wire format in [`SRD/docs/02-protocol.md`](SRD/docs/02-protocol.md) is normative, so open an issue to discuss any protocol change first.

Everyone taking part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md). Report security problems privately, as [`SECURITY.md`](SECURITY.md) explains.

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- LICENSE -->
## License

Distributed under the Apache License 2.0. See [`LICENSE`](LICENSE) for more information.

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- CONTACT -->
## Contact

Nadav Mordechai - [@nadav26740](https://github.com/nadav26740)

Project Link: [https://github.com/nadav26740/Useless-VPN](https://github.com/nadav26740/Useless-VPN)

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- ACKNOWLEDGMENTS -->
## Acknowledgments

* [OpenSSH](https://www.openssh.com/), whose host-key trust model and fingerprint format this project follows
* [OpenSSL](https://www.openssl.org/), [libuv](https://libuv.org/), [libmnl](https://netfilter.org/projects/libmnl/) and [nftables](https://netfilter.org/projects/nftables/)
* [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/), used to check the login protocol
* [Best-README-Template](https://github.com/othneildrew/Best-README-Template)

<p align="right">(<a href="#readme-top">back to top</a>)</p>



<!-- MARKDOWN LINKS & IMAGES -->
<!-- https://www.markdownguide.org/basic-syntax/#reference-style-links -->
[contributors-shield]: https://img.shields.io/github/contributors/nadav26740/Useless-VPN.svg?style=for-the-badge
[contributors-url]: https://github.com/nadav26740/Useless-VPN/graphs/contributors
[forks-shield]: https://img.shields.io/github/forks/nadav26740/Useless-VPN.svg?style=for-the-badge
[forks-url]: https://github.com/nadav26740/Useless-VPN/network/members
[stars-shield]: https://img.shields.io/github/stars/nadav26740/Useless-VPN.svg?style=for-the-badge
[stars-url]: https://github.com/nadav26740/Useless-VPN/stargazers
[issues-shield]: https://img.shields.io/github/issues/nadav26740/Useless-VPN.svg?style=for-the-badge
[issues-url]: https://github.com/nadav26740/Useless-VPN/issues
[license-shield]: https://img.shields.io/github/license/nadav26740/Useless-VPN.svg?style=for-the-badge
[license-url]: https://github.com/nadav26740/Useless-VPN/blob/main/LICENSE
<!-- Shields.io badges -->
[Cpp-shield]: https://img.shields.io/badge/C%2B%2B20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white
[Cpp-url]: https://en.cppreference.com/w/cpp/20
[CMake-shield]: https://img.shields.io/badge/CMake-064F8C?style=for-the-badge&logo=cmake&logoColor=white
[CMake-url]: https://cmake.org/
[OpenSSL-shield]: https://img.shields.io/badge/OpenSSL-721412?style=for-the-badge&logo=openssl&logoColor=white
[OpenSSL-url]: https://www.openssl.org/
[Linux-shield]: https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black
[Linux-url]: https://kernel.org/
