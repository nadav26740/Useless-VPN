#!/bin/sh
# Entrypoint for the useless-vpn server image.
#
# On first start it creates what docs/server.md section 2 sets up by hand: the host key,
# the client directories and server.conf (public_address taken from VPN_PUBLIC_ADDRESS).
# Then it runs vpn-server in the foreground. Extra arguments go to vpn-server (e.g. -v).
set -eu

CONF=/etc/vpnserver/server.conf
CLIENTS=/etc/vpnserver/clients
STATE=/var/lib/vpnserver/state

# Succeeds if $1 is a dotted-quad IPv4 address: four numbers 0-255, no leading zeros.
is_ipv4()
{
	case "$1" in
		*[!0-9.]* | .* | *. | *..*) return 1 ;;
	esac
	old_ifs=${IFS}
	IFS=.
	# shellcheck disable=SC2086 # split on the dots on purpose
	set -- $1
	IFS=${old_ifs}
	[ 4 -eq $# ] || return 1
	for part in "$@"
	do
		case "${part}" in
			0 | [1-9] | [1-9][0-9] | 1[0-9][0-9] | 2[0-4][0-9] | 25[0-5]) ;;
			*) return 1 ;;
		esac
	done
	return 0
}

mkdir -p "${CLIENTS}/bundles" /var/lib/vpnserver /run/vpnserver

if [ ! -f "${CONF}" ]
then
	if [ -z "${VPN_PUBLIC_ADDRESS:-}" ]
	then
		echo "vpn-entrypoint: ${CONF} doesn't exist and VPN_PUBLIC_ADDRESS isn't set." >&2
		echo "vpn-entrypoint: set it to the IPv4 address clients connect to." >&2
		exit 1
	fi
	if ! is_ipv4 "${VPN_PUBLIC_ADDRESS}"
	then
		echo "vpn-entrypoint: VPN_PUBLIC_ADDRESS '${VPN_PUBLIC_ADDRESS}' isn't an IPv4 address" >&2
		exit 1
	fi
	sed "s/^public_address = [^ ]*/public_address = ${VPN_PUBLIC_ADDRESS}/" \
		/usr/local/share/useless-vpn/server.conf.example > "${CONF}"
	echo "vpn-entrypoint: wrote ${CONF} with public_address ${VPN_PUBLIC_ADDRESS}"
fi

if [ ! -f /etc/vpnserver/host_key ]
then
	# Seed file format (SRD/docs/04 §3): base64 of 32 random bytes, root 0600. Same as
	# `vpnctl keygen`, which is a client tool and isn't in this image.
	(umask 077 && head -c 32 /dev/urandom | base64 > /etc/vpnserver/host_key)
	echo "vpn-entrypoint: generated /etc/vpnserver/host_key"
fi

# Owners and modes as in docs/server.md section 2.
touch "${CLIENTS}/authorized_clients"
chown -R vpnserver: "${CLIENTS}"
chmod 700 "${CLIENTS}" "${CLIENTS}/bundles"
chmod 600 "${CLIENTS}/authorized_clients"

# A state file left behind means the last run didn't exit cleanly: undo its changes first.
if [ -s "${STATE}" ]
then
	vpn-server --cleanup -c "${CONF}" || true
fi

exec vpn-server -c "${CONF}" "$@"
