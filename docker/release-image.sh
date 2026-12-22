#!/bin/sh
# Builds the server image and saves it as a file to attach to a GitHub Release.
#
# Usage:  sudo docker/release-image.sh [amd64|arm64] [JOBS]
#         (or without sudo if your user is in the docker group)
#
# Writes, in dist/:
#   useless-vpn-server-v<version>-docker-<arch>.tar.gz          the image (docker save, gzip)
#   useless-vpn-server-v<version>-docker-<arch>.tar.gz.sha256   its SHA-256 sum
# The version comes from project(... VERSION ...) in CMakeLists.txt. The image is tagged
# useless-vpn:<version> and useless-vpn:latest. Users load it with
#   docker load -i useless-vpn-server-v<version>-docker-<arch>.tar.gz
# Building for a CPU other than the host's needs QEMU: see docs/docker.md section 1.
set -eu

ARCH=${1:-amd64}
JOBS=${2:-$(nproc)}

case "${ARCH}" in
	amd64 | arm64) ;;
	*)
		echo "release-image: unknown arch '${ARCH}', use amd64 or arm64" >&2
		exit 2
		;;
esac

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "${ROOT}"

VERSION=$(sed -n 's/^project(vpn VERSION \([0-9.]*\).*/\1/p' CMakeLists.txt)
if [ -z "${VERSION}" ]
then
	echo "release-image: no version in CMakeLists.txt" >&2
	exit 1
fi

REVISION=$(git rev-parse HEAD 2>/dev/null || echo unknown)
if [ -n "$(git status --porcelain 2>/dev/null)" ]
then
	echo "release-image: warning: the work tree has uncommitted changes; they go into the image" >&2
	REVISION="${REVISION}-dirty"
fi

NAME="useless-vpn-server-v${VERSION}-docker-${ARCH}"
mkdir -p dist

echo "release-image: building useless-vpn:${VERSION} for linux/${ARCH} (${REVISION})"
# Fresh packages every time: the image's libraries are only as new as this build.
docker build --pull --no-cache \
	--platform "linux/${ARCH}" \
	--build-arg JOBS="${JOBS}" \
	--label org.opencontainers.image.version="${VERSION}" \
	--label org.opencontainers.image.revision="${REVISION}" \
	-t "useless-vpn:${VERSION}" -t useless-vpn:latest \
	.

echo "release-image: saving dist/${NAME}.tar.gz"
docker save "useless-vpn:${VERSION}" useless-vpn:latest | gzip -9 > "dist/${NAME}.tar.gz"
(cd dist && sha256sum "${NAME}.tar.gz" > "${NAME}.tar.gz.sha256")

# Under sudo, give the files back to the user who ran it.
if [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]
then
	chown "${SUDO_UID}:${SUDO_GID}" dist "dist/${NAME}.tar.gz" "dist/${NAME}.tar.gz.sha256"
fi

ls -l "dist/${NAME}.tar.gz" "dist/${NAME}.tar.gz.sha256"
cat "dist/${NAME}.tar.gz.sha256"
