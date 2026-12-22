#!/usr/bin/env bash
# Checks the server image with a real client (SRD/docs/08-testing.md §3b).
#
#   sudo tests/docker/run.sh <image> <build folder> [<image of an old release>]
#
# Needs Docker, but no sudo if your user may use Docker. The build folder must have the targets
# vpnctl and compat_client. With an old image, the new one also takes over its volumes, after the
# old server was killed. Everything it makes in Docker has the prefix uvpn-image-<pid> and is
# deleted at the end. No port of this machine is used: the client talks to the container's address.
set -u
[ 2 -eq $# ] || [ 3 -eq $# ] || { echo "usage: $0 <image> <build folder> [<old image>]" >&2; exit 2; }
IMAGE=$1
BUILD=$(realpath -- "$2") || exit 2
OLD_IMAGE=${3:-}
MAX_BYTES=30000000
NAME=uvpn-image-$$
SUBNET=${SUBNET:-10.213.77.0/24}
IP=${SUBNET%.*}.2
FAILED=0

for bin in cli/vpnctl tests/compat_client; do
	[ -x "$BUILD/$bin" ] || { echo "docker test: $BUILD/$bin is missing" >&2; exit 2; }
done
docker image inspect "$IMAGE" ${OLD_IMAGE:+"$OLD_IMAGE"} >/dev/null || exit 2
D=$(mktemp -d "${TMPDIR:-/tmp}/uvpn-image.XXXXXX") || exit 1

finish() {
	docker rm -f "$NAME" >/dev/null 2>&1
	docker volume rm -f "$NAME-etc" "$NAME-state" >/dev/null 2>&1
	docker network rm "$NAME" >/dev/null 2>&1
	rm -rf -- "$D"
}
BEST=$("$BUILD/tests/compat_client" --key-exchange) || exit 2 # the image has ML-KEM
trap finish EXIT
trap 'exit 130' INT TERM

check() {
	local what=$1
	shift
	if "$@"; then echo "  ok    $what"; else echo "  FAIL  $what"; FAILED=1; fi
}

# need <text> <command...>: a check that the rest of the run depends on.
need() {
	local what=$1
	shift
	if "$@"; then echo "  ok    $what"; return; fi
	echo "  FAIL  $what"
	docker logs --tail 40 "$NAME" 2>&1
	exit 1
}

quiet() { "$@" >/dev/null 2>&1; }
same() { [ "$1" = "$2" ] || { echo "        got '$1', expected '$2'"; return 1; }; }
inside() { docker exec "$NAME" "$@"; }
admin() { inside vpnserverctl "$@"; }

# start <image> [<docker run option...>]: the command of docs/docker.md §3, without the ports.
start() {
	local image=$1
	shift
	docker run -d --name "$NAME" --network "$NAME" --ip "$IP" \
		--cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
		-v "$NAME-etc:/etc/vpnserver" -v "$NAME-state:/var/lib/vpnserver" "$@" "$image" >/dev/null
}

ready() {
	local i
	for ((i = 0; i < 100; ++i)); do
		! quiet admin status || return 0
		[ true = "$(docker inspect -f '{{.State.Running}}' "$NAME")" ] || return 1
		sleep 0.1
	done
	return 1
}

# refused <text> [<docker run option...>]: the container ends with that message.
refused() {
	local text=$1 code
	shift
	start "$IMAGE" "$@" || return 1
	code=$(timeout 20 docker wait "$NAME")
	docker logs "$NAME" >"$D/refused" 2>&1
	docker rm -f "$NAME" >/dev/null
	# The next start must make the volumes itself: Docker fills new ones from the image.
	docker volume rm "$NAME-etc" "$NAME-state" >/dev/null || return 1
	[ 1 = "$code" ] && grep -qF -- "$text" "$D/refused"
}

# add_user <name>: create_user, then the bundle goes to the client as in docs/docker.md §4.
add_user() {
	quiet admin create_user "$1" &&
		quiet docker cp "$NAME:/etc/vpnserver/clients/bundles/$1.bundle" "$D/$1.bundle" &&
		inside rm "/etc/vpnserver/clients/bundles/$1.bundle" &&
		quiet "$BUILD/cli/vpnctl" import "$D/$1.bundle" --dir "$D/$1"
}

# session <user> [<protocol>]: logs in and sends pings over TCP and UDP (tests/compat). With a
# protocol, the key exchange must also be the best one that this machine's OpenSSL has.
session() {
	timeout 60 "$BUILD/tests/compat_client" "$D/$1/client.conf" >"$D/steps" 2>"$D/client.log" || {
		cat "$D/steps" "$D/client.log"
		return 1
	}
	[ 1 -eq $# ] ||
		{ grep -qx "protocol=$2" "$D/steps" && grep -qx "key_exchange=$BEST" "$D/steps"; }
}

# clean_exit: `docker stop` ends the server in time and with exit code 0.
clean_exit() {
	docker stop -t 10 "$NAME" >/dev/null && same "$(docker inspect -f '{{.State.ExitCode}}' "$NAME")" 0
}

has_ml_kem() { ! docker logs "$NAME" 2>&1 | grep -F "no post-quantum key exchange"; }
runs_as_vpnserver() { inside grep -qE '^Uid:([[:space:]]+999){4}$' /proc/1/status; }
small_enough() {
	local id bytes
	id=$(docker create "$IMAGE") || return 1
	bytes=$(docker export "$id" | wc -c)
	docker rm "$id" >/dev/null
	echo "        $bytes bytes, at most $MAX_BYTES"
	[ 0 -lt "$bytes" ] && [ "$MAX_BYTES" -ge "$bytes" ]
}

docker network create --subnet "$SUBNET" "$NAME" >/dev/null || {
	echo "docker test: choose a free network, for example SUBNET=10.99.88.0/24" >&2
	exit 1
}

echo "== the image"
check "its size" small_enough
check "no address: it says what is missing" refused "VPN_PUBLIC_ADDRESS isn't set"
check "a wrong address is refused" refused "isn't an IPv4 address" -e VPN_PUBLIC_ADDRESS=1.2.3.400

if [ -n "$OLD_IMAGE" ]; then
	echo "== volumes of $OLD_IMAGE"
	# v0.5.0 always writes ip_forward, which Docker's defaults and its AppArmor profile forbid.
	need "the old image starts" start "$OLD_IMAGE" -e VPN_PUBLIC_ADDRESS="$IP" \
		--security-opt systempaths=unconfined --security-opt apparmor=unconfined
	need "its server is ready" ready
	need "it makes the user alice" add_user alice
	check "alice uses the tunnel" session alice
	old_ids="$(inside id -u vpnserver) $(inside id -g vpnserver)"
	quiet docker kill "$NAME" # no cleanup: the state file stays behind for the new server
	quiet docker rm "$NAME"
	need "the new image starts on its volumes" start "$IMAGE"
	need "its server is ready" ready
	check "vpnserver has the same ids" same "$(inside id -u vpnserver) $(inside id -g vpnserver)" "$old_ids"
	check "alice's old bundle still works" session alice 3
else
	echo "== new volumes"
	need "the image starts" start "$IMAGE" -e VPN_PUBLIC_ADDRESS="$IP"
	need "the server is ready" ready
	need "it makes the user alice" add_user alice
	check "alice uses the tunnel" session alice 3
fi

echo "== use"
check "the server runs as vpnserver" runs_as_vpnserver
check "its OpenSSL has post-quantum key exchange" has_ml_kem
need "it makes the user bob" add_user bob
check "docker restart works" quiet docker restart -t 10 "$NAME"
need "the server is ready again" ready
check "bob uses the tunnel" session bob 3
check "docker stop gives exit code 0" clean_exit

if [ 0 -ne "$FAILED" ]; then
	echo "-- the end of the server's log"
	docker logs --tail 40 "$NAME" 2>&1
	echo "FAILED"
	exit 1
fi
echo "passed"
