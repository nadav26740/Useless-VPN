#!/bin/sh
# Collects the files of the server image, which has no base image (Dockerfile, decision S20).
#
# Usage:  docker/collect-root.sh <vpn-server> <vpnserverctl> <new folder>
#
# Runs in the Dockerfile's build stage. The folder gets the two programs (stripped), the shared
# libraries they load, a static busybox with a few commands, and /etc/passwd with vpnserver.
# For each Ubuntu package that a file comes from it also gets the license, and the entry of the
# package database where scanners look for it (/var/lib/dpkg/status.d, as in distroless images).
set -eu

[ 3 -eq $# ] || { echo "usage: $0 <vpn-server> <vpnserverctl> <new folder>" >&2; exit 2; }
SERVER=$1
CTL=$2
OUT=$3
SOURCES=$(cd "$(dirname "$0")/.." && pwd)
BUSYBOX=/usr/bin/busybox

# What the entrypoint needs, and a few for `docker exec`. The others: `busybox <command>`.
COMMANDS="base64 cat chmod chown cp grep head id ls mkdir mv ps rm sed sh tail tar touch vi"

# The uid and gid that `useradd --system` gave vpnserver in the images up to v0.5.0. The files in
# existing volumes belong to them, so they must not change.
VPNSERVER_ID=999

fail()
{
	echo "collect-root: $*" >&2
	exit 1
}

# Copies a file of an Ubuntu package to the same path, and records the package.
add_packaged()
{
	real=$(realpath "$1")
	package=$(dpkg -S "${real}") || fail "no package has ${real}"
	package=${package%%: *}
	name=${package%%:*}
	# /lib is a link to /usr/lib: use the real folder, but keep the name that programs ask for.
	folder=$(realpath "$(dirname "$1")")
	mkdir -p "${OUT}${folder}"
	cp -L "$1" "${OUT}${folder}/"
	if [ ! -f "${OUT}/var/lib/dpkg/status.d/${name}" ]
	then
		dpkg-query -s "${package}" > "${OUT}/var/lib/dpkg/status.d/${name}"
		mkdir -p "${OUT}/usr/share/doc/${name}"
		cp -L "/usr/share/doc/${name}/copyright" "${OUT}/usr/share/doc/${name}/"
	fi
}

mkdir "${OUT}" # fails if it exists, so nothing old gets into the image
chmod 755 "${OUT}"
umask 022
mkdir -p "${OUT}/usr/bin" "${OUT}/usr/lib" "${OUT}/usr/lib64" "${OUT}/usr/local/bin" \
	"${OUT}/usr/share" "${OUT}/var/lib/dpkg/status.d" "${OUT}/etc/vpnserver/clients/bundles" \
	"${OUT}/var/lib/vpnserver" "${OUT}/run/vpnserver"
ln -s usr/bin "${OUT}/bin"
ln -s usr/lib "${OUT}/lib"
ln -s usr/lib64 "${OUT}/lib64"

strip -o "${OUT}/usr/local/bin/vpn-server" "${SERVER}"
strip -o "${OUT}/usr/local/bin/vpnserverctl" "${CTL}"

# ldd prints "name => /path (address)", and "/path (address)" for the loader.
libraries=$(ldd "${SERVER}" "${CTL}")
case "${libraries}" in
	*"not found"*) fail "a library is missing: ${libraries}" ;;
esac
for library in $(echo "${libraries}" | grep -o '/[^ ]* (0x' | sed 's/ (0x$//' | sort -u)
do
	add_packaged "${library}"
done

add_packaged "${BUSYBOX}"
for command in ${COMMANDS}
do
	"${BUSYBOX}" --list | grep -qx "${command}" || fail "busybox has no ${command}"
	ln -s busybox "${OUT}/usr/bin/${command}"
done

cat > "${OUT}/etc/passwd" <<EOF
root:x:0:0:root:/:/bin/sh
vpnserver:x:${VPNSERVER_ID}:${VPNSERVER_ID}::/nonexistent:/bin/false
EOF
cat > "${OUT}/etc/group" <<EOF
root:x:0:
vpnserver:x:${VPNSERVER_ID}:
EOF
cp -L /etc/os-release "${OUT}/etc/os-release" # scanners need the Ubuntu version
cp -a /usr/share/common-licenses "${OUT}/usr/share/"

install -D -m 644 "${SOURCES}/config/server.conf.example" \
	"${OUT}/usr/local/share/useless-vpn/server.conf.example"
install -D -m 644 "${SOURCES}/LICENSE" "${OUT}/usr/local/share/doc/useless-vpn/LICENSE"
install -m 755 "${SOURCES}/docker/entrypoint.sh" "${OUT}/usr/local/bin/vpn-entrypoint"

# The programs must start with nothing but these files. Both answer --help with their usage.
if [ 0 -eq "$(id -u)" ]
then
	for program in vpn-server vpnserverctl
	do
		case "$(chroot "${OUT}" "/usr/local/bin/${program}" --help 2>&1)" in
			usage:*) ;;
			*) fail "${program} doesn't start in the image" ;;
		esac
	done
fi
du -sh "${OUT}"
