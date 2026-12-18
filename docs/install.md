# Install

useless-vpn runs on Linux only. You build it from source with CMake.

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

The kernel needs the TUN driver (`/dev/net/tun`) and nftables. Both are standard on current distributions.

## 2. Build

For use, build in Release mode:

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

The unit tests need no root (a few skip themselves without it). The end-to-end tests need root, `python3` and a build in `build`. They run in temporary network namespaces and don't change the host's network:

```sh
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

Nothing goes into `/etc`: the configs and keys are yours to create, so a reinstall never overwrites them. Installing doesn't enable or start a service either.

Use `--prefix /some/dir` to install somewhere else. The units' `ExecStart` then points at `/some/dir/bin`. systemd only searches a few unit folders, so for a prefix other than `/usr/local` or `/usr`, either link the unit with `sudo systemctl link /some/dir/lib/systemd/system/vpn-server.service`, or configure with `-DVPN_SYSTEMD_UNIT_DIR=/etc/systemd/system` to install the units there. Package builds use `DESTDIR` as usual; the paths inside the units leave it out.

Then follow the [server guide](server.md) or the [client guide](client.md).

## 5. Uninstall

Stop the services first, so they undo their network changes:

```sh
sudo systemctl disable --now vpn-server vpn-client 2>/dev/null
sudo xargs rm -f < build-release/install_manifest.txt
sudo systemctl daemon-reload
```

`/etc/vpnserver` and `/etc/vpnclient` hold keys. Delete them only when you don't need those keys any more.
