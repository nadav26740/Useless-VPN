/**
 * @file tun_config.h
 * @brief TunConfig (prefix TUNCFG_): the TUN_CONFIG control payload of
 *        SRD/docs/02-protocol.md §6.1.
 *
 * Wire order: tun_ip 4 | prefix_len 1 | session_id 4 | mtu 2 | features 1 |
 * [tun_ip6 16 | prefix6_len 1 if features bit0] | [dns_count 1 | dns 4*n if features bit1].
 * Length = 12 + (bit0 ? 17 : 0) + (bit1 ? 1 + 4n : 0), so 12..42 bytes.
 */
#ifndef VPN_TUN_CONFIG_H
#define VPN_TUN_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TUNCFG_FEATURE_IPV6 0x01u
#define TUNCFG_FEATURE_DNS 0x02u
#define TUNCFG_FEATURES_RESERVED 0xFCu
#define TUNCFG_MAX_DNS 3
#define TUNCFG_PREFIX_LEN 24
#define TUNCFG_MIN_SIZE 12
#define TUNCFG_MAX_SIZE 42

typedef struct
{
	uint8_t tun_ip[4];       /**< IPv4, network order. */
	uint8_t prefix_len;      /**< Always 24. */
	uint32_t session_id;
	uint16_t mtu;            /**< 576..1500. */
	uint8_t features;        /**< TUNCFG_FEATURE_* bits. */
	uint8_t tun_ip6[16];     /**< Valid only with TUNCFG_FEATURE_IPV6. */
	uint8_t prefix6_len;     /**< 1..128, valid only with TUNCFG_FEATURE_IPV6. */
	uint8_t dns_count;       /**< 1..3, valid only with TUNCFG_FEATURE_DNS. */
	uint8_t dns[TUNCFG_MAX_DNS][4];
} tun_config_t;

/** @brief True when an IPv6 address is assigned. @param cfg Config. */
bool TUNCFG_HasIpv6(const tun_config_t* cfg);

/** @brief True when DNS servers are pushed. @param cfg Config. */
bool TUNCFG_HasDns(const tun_config_t* cfg);

/**
 * @brief Returns the encoded size of a config.
 * @param cfg Config.
 * @return Size in bytes (12..42).
 */
size_t TUNCFG_EncodedSize(const tun_config_t* cfg);

/**
 * @brief Encodes a config.
 * @param cfg Config to encode; it must pass the same checks as TUNCFG_Decode.
 * @param out Output buffer.
 * @param cap Size of out.
 * @param written Receives the number of bytes written.
 * @return VPN_OK; VPN_EINVAL for NULL arguments, cap too small, or an invalid config (prefix_len
 *         not 24, mtu out of range, reserved feature bits, dns_count out of 1..3, prefix6_len 0 or
 *         > 128).
 */
int TUNCFG_Encode(const tun_config_t* cfg, uint8_t* out, size_t cap, size_t* written);

/**
 * @brief Decodes a TUN_CONFIG payload. The length must match the features exactly.
 * @param in Payload bytes.
 * @param len Payload length.
 * @param out Receives the config (fields not present are zeroed).
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a wrong length, reserved feature
 *         bits, prefix_len not 24, mtu out of range, dns_count out of 1..3 or a bad prefix6_len.
 */
int TUNCFG_Decode(const uint8_t* in, size_t len, tun_config_t* out);

#endif /* VPN_TUN_CONFIG_H */
