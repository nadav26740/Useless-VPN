#!/bin/sh
# Entrypoint for the useless-vpn server image.
#
# On first start it creates what README.md "2. Server" sets up by hand: the host key,
# the client directories and server.conf (public_address taken from VPN_PUBLIC_ADDRESS).
# Then it runs vpn-server in the foreground. Extra arguments go to vpn-server (e.g. -v).
set -eu

CONF=/etc/vpnserver/server.conf
CLIENTS=/etc/vpnserver/clients
STATE=/var/lib/vpnserver/state

mkdir -p "${CLIENTS}/bundles" /var/lib/vpnserver /run/vpnserver

if [ ! -f "${CONF}" ]
then
	if [ -z "${VPN_PUBLIC_ADDRESS:-}" ]
	then
		echo "vpn-entrypoint: ${CONF} doesn't exist and VPN_PUBLIC_ADDRESS isn't set." >&2
		echo "vpn-entrypoint: set it to the IPv4 address clients connect to." >&2
		exit 1
	fi
	case "${VPN_PUBLIC_ADDRESS}" in
		*[!0-9.]*)
			echo "vpn-entrypoint: VPN_PUBLIC_ADDRESS must be an IPv4 address" >&2
			exit 1
			;;
	esac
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

touch "${CLIENTS}/authorized_clients"
chown -R vpnserver: "${CLIENTS}"
chmod 700 "${CLIENTS}/bundles"
chmod 600 "${CLIENTS}/authorized_clients"

# A state file left behind means the last run didn't exit cleanly: undo its changes first.
if [ -s "${STATE}" ]
then
	vpn-server --cleanup -c "${CONF}" || true
fi

exec vpn-server -c "${CONF}" "$@"
