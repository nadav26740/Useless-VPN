# useless-vpn server image.
#
# Build:  docker build -t useless-vpn .
#         docker build --build-arg JOBS=1 -t useless-vpn .    # 1 GB machines
# Run:    see docs/docker.md
#
# Server only: the image holds vpn-server and vpnserverctl. Its entrypoint runs
# vpn-server; use `docker exec <container> vpnserverctl ...` to manage users.

# ---- build ------------------------------------------------------------------
# Ubuntu 26.04 ships OpenSSL 3.5, the first version with ML-KEM (post-quantum key exchange).
FROM ubuntu:26.04 AS build

RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		build-essential cmake pkg-config busybox-static \
		libuv1-dev libssl-dev libmnl-dev libnftables-dev \
	&& rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Parallel compile jobs. Each g++ takes up to ~350 MB, so keep this low on small hosts.
# Warnings don't fail this build: the Debug build with -Werror is where they are caught.
ARG JOBS=2
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release -DVPN_BUILD_TESTS=OFF -DVPN_WERROR=OFF \
	&& cmake --build /build -j "${JOBS}" --target vpn-server vpnserverctl \
	&& docker/collect-root.sh /build/server/vpn-server /build/cli/vpnserverctl /image

# ---- runtime ----------------------------------------------------------------
# No base image: only the two programs, the libraries they load and a static busybox for the
# entrypoint. There is no package manager, so security fixes come with a rebuilt image.
FROM scratch

LABEL org.opencontainers.image.title="useless-vpn server" \
	org.opencontainers.image.source="https://github.com/nadav26740/Useless-VPN" \
	org.opencontainers.image.licenses="Apache-2.0"

ENV PATH=/usr/local/bin:/usr/bin:/bin

COPY --from=build /image/ /

# Keys, users and server.conf; and the state file used to undo changes after a crash.
VOLUME ["/etc/vpnserver", "/var/lib/vpnserver"]

EXPOSE 443/tcp 52550/udp

ENTRYPOINT ["/usr/local/bin/vpn-entrypoint"]
CMD []
