# useless-vpn server image.
#
# Build:  docker build -t useless-vpn .
#         docker build --build-arg JOBS=1 -t useless-vpn .    # 1 GB machines
# Run:    see docs/docker.md
#
# Server only: the image holds vpn-server and vpnserverctl. Its entrypoint runs
# vpn-server; use `docker exec <container> vpnserverctl ...` to manage users.

# ---- build ------------------------------------------------------------------
# Ubuntu 24.04 ships g++ 13, the minimum for <format>.
FROM ubuntu:24.04 AS build

RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		build-essential cmake pkg-config \
		libuv1-dev libssl-dev libmnl-dev libnftables-dev \
	&& rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Parallel compile jobs. Each g++ takes up to ~350 MB, so keep this low on small hosts.
# Warnings don't fail this build: the Debug build with -Werror is where they are caught.
ARG JOBS=2
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release -DVPN_BUILD_TESTS=OFF -DVPN_WERROR=OFF \
	&& cmake --build /build -j "${JOBS}" --target vpn-server vpnserverctl

# ---- runtime ----------------------------------------------------------------
FROM ubuntu:24.04

LABEL org.opencontainers.image.title="useless-vpn server" \
	org.opencontainers.image.source="https://github.com/nadav26740/Useless-VPN" \
	org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		libuv1t64 libssl3t64 libmnl0 libnftables1 \
	&& rm -rf /var/lib/apt/lists/* \
	&& useradd --system --no-create-home --shell /usr/sbin/nologin vpnserver \
	&& mkdir -p /etc/vpnserver/clients/bundles /var/lib/vpnserver /run/vpnserver

COPY --from=build /build/server/vpn-server /build/cli/vpnserverctl /usr/local/bin/
COPY config/server.conf.example /usr/local/share/useless-vpn/server.conf.example
COPY LICENSE /usr/local/share/doc/useless-vpn/LICENSE
COPY docker/entrypoint.sh /usr/local/bin/vpn-entrypoint

# Keys, users and server.conf; and the state file used to undo changes after a crash.
VOLUME ["/etc/vpnserver", "/var/lib/vpnserver"]

EXPOSE 443/tcp 52550/udp

ENTRYPOINT ["/usr/local/bin/vpn-entrypoint"]
CMD []
