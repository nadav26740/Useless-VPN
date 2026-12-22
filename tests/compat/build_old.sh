#!/usr/bin/env bash
# Builds an old release for the compatibility tests (SRD/docs/08-testing.md §2d).
#
#   tests/compat/build_old.sh <tag> <folder>        e.g. v0.5.0 build-v0.5.0
#
# The sources come from the git tag. The only file added to them is today's compat_client.cpp, which
# drives the old client's own code. The build is in <folder>/build. Run it again to update it.
set -eu
[ 2 -eq $# ] || { echo "usage: $0 <tag> <folder>" >&2; exit 2; }
TAG=$1
mkdir -p -- "$2"
DIR=$(realpath -- "$2")
cd "$(dirname -- "$0")/../.."

git rev-parse -q --verify "$TAG^{commit}" >/dev/null || {
	echo "the tag $TAG is missing: git fetch origin tag $TAG" >&2
	exit 1
}
mkdir -p "$DIR/src"
git archive "$TAG" | tar -x -C "$DIR/src"
# The build makes tests/integration/test_<name>.cpp into the program test_integration_<name>.
cp tests/compat/compat_client.cpp "$DIR/src/tests/integration/test_compat_client.cpp"
cmake -S "$DIR/src" -B "$DIR/build" -DCMAKE_BUILD_TYPE=Debug
cmake --build "$DIR/build" -j "${JOBS:-$(nproc)}" --target \
	vpn-server vpn-client vpnctl vpnserverctl test_integration_compat_client
