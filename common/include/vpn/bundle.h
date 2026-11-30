/**
 * @file bundle.h
 * @brief User bundle reader and writer (prefix BUNDLE_): SRD/docs/10-server-config-and-admin.md §5.
 *
 * A bundle carries a client's seed, the server's known_hosts line and a client.conf. The markers
 * must appear in this exact order:
 *   -----BEGIN USELESS-VPN BUNDLE v1-----
 *   name: <name>
 *   created: <ISO-8601 UTC>
 *   -----BEGIN CLIENT_KEY----- <base64 seed> -----END CLIENT_KEY-----
 *   -----BEGIN KNOWN_HOSTS----- <ip> ed25519 <base64 pub> -----END KNOWN_HOSTS-----
 *   -----BEGIN CLIENT_CONF----- <client.conf lines, verbatim> -----END CLIENT_CONF-----
 *   -----END USELESS-VPN BUNDLE v1-----
 * (each marker and value on its own line). Bundles hold a secret: they are written 0600 and the
 * serialized text must be wiped with BUNDLE_FreeText.
 */
#ifndef VPN_BUNDLE_H
#define VPN_BUNDLE_H

#include "vpn/keyfile.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define BUNDLE_NAME_MAX 32
#define BUNDLE_CREATED_SIZE 32
#define BUNDLE_MAX_FILE_SIZE (64 * 1024)

typedef struct
{
	char name[BUNDLE_NAME_MAX + 1];
	char created[BUNDLE_CREATED_SIZE];
	uint8_t seed[KEYFILE_SEED_SIZE];
	char server_ip[KEYFILE_IP_SIZE];
	uint8_t server_pub[KEYFILE_PUB_SIZE];
	char* client_conf;      /**< Heap text, owned; every line ends with '\n'. */
	size_t client_conf_len;
} bundle_t;

/**
 * @brief Checks a user name against [a-z0-9_-]{1,32}.
 * @param name Name.
 * @return true when valid.
 */
bool BUNDLE_ValidName(const char* name);

/**
 * @brief Formats a UTC time as "YYYY-MM-DDTHH:MM:SSZ".
 * @param t Time.
 * @param out Output text.
 * @param cap Size of out (>= 21).
 * @return VPN_OK, or VPN_EINVAL for NULL out, cap too small or a time that can't be converted.
 */
int BUNDLE_FormatTime(time_t t, char* out, size_t cap);

/**
 * @brief Builds the client.conf text of a bundle (the template of §5).
 * @param server_ip Server public IPv4.
 * @param tcp_port Server TCP port.
 * @param udp_port Server UDP port.
 * @param out Receives a heap NUL-terminated text (free() it).
 * @param len Receives its length (may be NULL).
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ENOMEM.
 */
int BUNDLE_MakeClientConf(const char* server_ip, uint16_t tcp_port, uint16_t udp_port, char** out,
                          size_t* len);

/**
 * @brief Serializes a bundle.
 * @param bundle Bundle; name must be valid, server_ip an IPv4, client_conf non-NULL with lines that
 *        don't start with "-----".
 * @param out Receives heap text; release it with BUNDLE_FreeText (it holds the seed).
 * @param len Receives the length.
 * @return VPN_OK; VPN_EINVAL for NULL arguments or invalid fields; VPN_ENOMEM.
 */
int BUNDLE_Serialize(const bundle_t* bundle, char** out, size_t* len);

/**
 * @brief Wipes and frees text from BUNDLE_Serialize.
 * @param text Text; NULL is ignored.
 * @param len Its length.
 */
void BUNDLE_FreeText(char* text, size_t len);

/**
 * @brief Parses a bundle.
 * @param text Text.
 * @param len Text length.
 * @param out Receives the bundle; release with BUNDLE_Clear. Zeroed on failure.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a marker out of order, an unknown,
 *         missing or duplicate header field, a bad name, seed or known_hosts line; VPN_ENOMEM.
 */
int BUNDLE_Parse(const char* text, size_t len, bundle_t* out);

/**
 * @brief Writes a bundle file atomically with mode 0600.
 * @param bundle Bundle.
 * @param path File path.
 * @return VPN_OK, or the errors of BUNDLE_Serialize, or VPN_EIO.
 */
int BUNDLE_Save(const bundle_t* bundle, const char* path);

/**
 * @brief Reads and parses a bundle file (at most BUNDLE_MAX_FILE_SIZE bytes).
 * @param path File path.
 * @param out Receives the bundle; release with BUNDLE_Clear.
 * @return VPN_OK; VPN_EIO when the file can't be read; otherwise as BUNDLE_Parse.
 */
int BUNDLE_Load(const char* path, bundle_t* out);

/**
 * @brief Zeroizes the seed and frees the client.conf text.
 * @param bundle Bundle; NULL is ignored.
 */
void BUNDLE_Clear(bundle_t* bundle);

#endif /* VPN_BUNDLE_H */
