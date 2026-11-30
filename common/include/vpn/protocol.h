/**
 * @file protocol.h
 * @brief Protocol constants from SRD/docs/02-protocol.md §10 (and labels from §4, decision P16).
 *
 * Times ending in _MS are milliseconds, _S are seconds.
 */
#ifndef VPN_PROTOCOL_H
#define VPN_PROTOCOL_H

#include <stdint.h>

#define VPN_PROTOCOL_VERSION 1

#define VPN_DEFAULT_TCP_PORT 443
#define VPN_DEFAULT_UDP_PORT 52550

#define VPN_MAX_FRAME_BODY 4096
#define VPN_HEADER_SIZE 10
#define VPN_TAG_SIZE 16
#define VPN_UDP_PREFIX_SIZE 4
#define VPN_TCP_PREFIX_SIZE 2

#define VPN_DEFAULT_MTU 1400
#define VPN_MIN_MTU 576
#define VPN_MAX_MTU 1500

#define VPN_CLOCK_SKEW_MAX_S 10
#define VPN_CONNECT_TIMEOUT_MS 10000
#define VPN_HANDSHAKE_TIMEOUT_MS 10000
#define VPN_TUN_CONFIG_TIMEOUT_MS 10000

#define VPN_QUIET_MS 10000
#define VPN_DEAD_MS 30000
#define VPN_SERVER_IDLE_MS 40000

#define VPN_UDP_PROBE_TIMEOUT_MS 3000
#define VPN_UDP_SWITCH_TIMEOUT_MS 5000

#define VPN_REKEY_INTERVAL_S 300
#define VPN_REKEY_TIMEOUT_MS 10000
#define VPN_KEY_GRACE_MS 10000
#define VPN_REKEY_COUNTER_THRESHOLD (UINT64_C(1) << 32)
#define VPN_COUNTER_HARD_LIMIT (UINT64_C(1) << 48)

#define VPN_IP_LEASE_S 300
#define VPN_HANDSHAKES_IN_PROGRESS 16
#define VPN_HANDSHAKES_PER_IP 5
#define VPN_HANDSHAKE_RATE_WINDOW_S 10

#define VPN_REPLAY_WINDOW 2048

#define VPN_TCP_FAIL_LIMIT 10
#define VPN_TCP_FAIL_WINDOW_MS 10000

#define VPN_BACKOFF_INITIAL_MS 1000
#define VPN_BACKOFF_MAX_MS 60000

#define VPN_TCP_HIGH_WATER (1024u * 1024u)
#define VPN_IO_BATCH 64

#define VPN_LABEL_SERVER_HELLO "useless-vpn-v1 server hello"
#define VPN_LABEL_CLIENT_AUTH "useless-vpn-v1 client auth"
#define VPN_LABEL_C2S "useless-vpn-v1 c2s"
#define VPN_LABEL_S2C "useless-vpn-v1 s2c"

#endif /* VPN_PROTOCOL_H */
