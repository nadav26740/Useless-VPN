# Install

useless-vpn runs on Linux only. You build it from source with CMake, or use the prebuilt files of a release (section 2). For the server there is also a [Docker image](docker.md).

## 1. Prerequisites

| Requirement | Minimum | Debian / Ubuntu | Fedora |
|---|---|---|---|
| C++ compiler, make | g++ 13 or clang 17 | `build-essential` | `gcc-c++ make` |
| CMake | 3.20 | `cmake` | `cmake` |
| pkg-config | | `pkg-config` | `pkgconf` |
| libuv | 1.44 | `libuv1-dev` | `libuv-devel` |
| OpenSSL | 3.0 | `libssl-dev` | `openssl-devel` |
| libmnl | 1.0.4 | `libmnl-dev` | `libmnl-devel` |
| libnftables | 1.0 | `libnftables-dev` | `nftables-devel` |

Debian / Ubuntu:

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libssl-dev libmnl-dev libnftables-dev
```

Fedora:

```sh
sudo dnf install gcc-c++ make cmake pkgconf libuv-devel openssl-devel libmnl-devel nftables-devel
```

Amazon Linux 2023, RHEL 9 and similar ship g++ 11 as `gcc-c++`, which has no `<format>`. Install a newer compiler next to it and point CMake at it in a fresh build directory:

```sh
# Amazon Linux 2023
sudo dnf install gcc14 gcc14-c++
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_COMPILER=gcc14-g++

# RHEL / Rocky / Alma 9
sudo dnf install gcc-toolset-13
scl enable gcc-toolset-13 -- cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
```

Install the `-dev` / `-devel` packages, not just the runtime libraries. Many systems already ship `libssl.so`, `libmnl.so` and `libnftables.so`, but the build also needs the headers and the `.pc` files. Check that pkg-config finds all four:

```sh
for p in libuv openssl libmnl libnftables; do echo -n "$p: "; pkg-config --modversion $p; done
```

If one is missing, `cmake` stops at configure time with `Package '<name>' not found`.

Post-quantum key exchange needs OpenSSL 3.5 or later on both the client and the server, when they run and not when they are built. Ubuntu 24.04 has 3.0 and Ubuntu 26.04 has 3.5; check yours with `openssl version`. With an older one everything else works, and logins use X25519.

The kernel needs the TUN driver (`/dev/net/tun`) and nftables. Both are standard on current distributions.

## 2. Build

Every version tag also gets a [GitHub Release](https://github.com/nadav26740/Useless-VPN/releases) with the installed files for Ubuntu 24.04 x86_64 (`useless-vpn-v<version>-ubuntu24.04-x86_64.tar.gz`, built in Release). It needs the runtime libraries (`sudo apt install libuv1t64 libssl3t64 libmnl0 libnftables1`); unpack it and copy its `usr/` tree to `/`.

On any other system, build from source, in Release mode:

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j
```

The binaries end up in:

| Binary | Path |
|---|---|
| `vpn-server` | `build-release/server/vpn-server` |
| `vpn-client` | `build-release/client/vpn-client` |
| `vpnctl` | `build-release/cli/vpnctl` |
| `vpnserverctl` | `build-release/cli/vpnserverctl` |

A Debug build (`-DCMAKE_BUILD_TYPE=Debug`) turns on AddressSanitizer and UndefinedBehaviorSanitizer, and adds the server's test flags (`--no-root`, `--no-tun` and others, see [`SRD/docs/07-test-server.md`](../SRD/docs/07-test-server.md)). It is slower, and Release builds reject those flags.

## 3. Run the tests

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The unit tests need no root (a few skip themselves without it). The root tests and the end-to-end tests need root, `python3` and a build in `build`. They run in temporary network namespaces and don't change the host's network:

```sh
sudo ctest --test-dir build -L root --output-on-failure    # the unit tests that need root
sudo tests/e2e/run.sh
sudo tests/e2e/run_server.sh
```

`ctest` also runs a short 100-client test (20 clients, no root). The full one, with 100 clients, is `build/tests/load_clients`; see [`tests/load/README.md`](../tests/load/README.md). The ProVerif models run only when `proverif` is installed. The fuzz targets need clang and `-DVPN_FUZZ=ON`. See [`SRD/docs/08-testing.md`](../SRD/docs/08-testing.md) for the whole test plan.

## 4. Install

```sh
sudo cmake --install build-release
```

This installs:

| What | Where |
|---|---|
| `vpn-server`, `vpnserverctl`, `vpn-client`, `vpnctl` | `/usr/local/bin` |
| `vpn-server.service`, `vpn-client.service` | `/usr/local/lib/systemd/system`, which systemd searches |
| `server.conf.example`, `client.conf.example` | `/usr/local/share/doc/useless-vpn` |
| `50-useless-vpn.rules`, the polkit rule for starting the client without a password | `/usr/share/polkit-1/rules.d` (see below) |

Nothing goes into `/etc`: the configs and keys are yours to create, so a reinstall never overwrites them. Installing doesn't enable or start a service either.

### Start the client without a password (polkit, for the GUI)

The desktop GUI starts the client with `pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf`. The polkit rule `50-useless-vpn.rules` lets members of the group `vpnusers` run exactly that command, with or without `-v`, without typing a password. pkexec asks for the admin password as usual for any other program, path or arguments, and for everyone outside the group. Until the group exists, the rule allows nothing.

Create the group and add each user who may start the VPN:

```sh
sudo groupadd --system vpnusers
sudo usermod -aG vpnusers <user>
```

The user must log out and in again before the new group counts. Check with `id <user>`, then try it from that user's desktop session:

```sh
pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf    # no password prompt
```

To let the same users run `vpnctl` without `sudo`, also set `control_socket_group = vpnusers` under `[paths]` in `client.conf` ([client guide](client.md#4-settings)).

A member of `vpnusers` can start the client as root this way, with the root-owned config in `/etc/vpnclient`. Add only people who may control this machine's VPN ([threat model](../SRD/docs/13-threat-model.md), R13).

**Why `/usr/share/polkit-1/rules.d`.** polkit doesn't read rules from `/usr/local`: older versions read only `/etc/polkit-1/rules.d` and `/usr/share/polkit-1/rules.d` (newer ones also read `/usr/local/share/polkit-1/rules.d` and `/run/polkit-1/rules.d`). `/etc/polkit-1/rules.d` belongs to the admin, and this install puts nothing into `/etc`, so the rule goes to `/usr/share/polkit-1/rules.d`, where installed software puts its rules. That holds for the prefixes `/usr/local` and `/usr`. Don't edit the installed file, which a reinstall replaces. polkit loads the rules of both folders, asks them in file-name order (`/etc` first on a tie) and stops at the first one that answers. So to change what this rule allows, put your own rule into `/etc/polkit-1/rules.d/50-useless-vpn.rules`: it answers first. To turn the rule off, have yours return `polkit.Result.AUTH_ADMIN` for the same check; to switch off password-free starts entirely, remove the group. polkit notices changed rules at once; nothing needs a restart.

The rule needs polkit 0.106 or later, which reads JavaScript `.rules` files. Ubuntu 22.04 ships polkit 0.105, which ignores them, so there pkexec always asks for the password.

The rule names `/usr/local/bin/vpn-client`, the path the GUI runs. With another `--prefix` the rule is installed under `<prefix>/share/polkit-1/rules.d`, where polkit doesn't look. To use the rule there, copy it to `/etc/polkit-1/rules.d` and change the path inside. Configure with `-DVPN_POLKIT_RULES_DIR=<dir>` to install it somewhere else (relative to the prefix, or absolute).

Use `--prefix /some/dir` to install somewhere else (the polkit rule above then stays under the prefix). The units' `ExecStart` then points at `/some/dir/bin`. systemd only searches a few unit folders, so for a prefix other than `/usr/local` or `/usr`, either link the unit with `sudo systemctl link /some/dir/lib/systemd/system/vpn-server.service`, or configure with `-DVPN_SYSTEMD_UNIT_DIR=/etc/systemd/system` to install the units there. Package builds use `DESTDIR` as usual; the paths inside the units leave it out.

Then follow the [server guide](server.md) or the [client guide](client.md).

## 5. Uninstall

Stop the services first, so they undo their network changes:

```sh
sudo systemctl disable --now vpn-server vpn-client 2>/dev/null
sudo xargs rm -f < build-release/install_manifest.txt
sudo systemctl daemon-reload
```

The manifest lists the polkit rule too. The group `vpnusers` stays; remove it with `sudo groupdel vpnusers` once nothing else uses it.

`/etc/vpnserver` and `/etc/vpnclient` hold keys. Delete them only when you don't need those keys any more.
