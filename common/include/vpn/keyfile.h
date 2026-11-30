/**
 * @file keyfile.h
 * @brief Key and trust files (prefix KEYFILE_): SRD/docs/04-config-and-control.md §3.
 *
 * - Seed file (client_key, server host_key): one line with the standard padded base64 of the
 *   32-byte Ed25519 seed; '#' lines ignored; must be a regular file, mode 0600, owned by the
 *   expected uid.
 * - known_hosts: `<server_ip> ed25519 <base64 32-byte pub>` per line; '#' lines ignored.
 * - Public key text: `ed25519 <base64 pub>` (the key part of an authorized_clients line).
 * - Fingerprint: `SHA256:` + unpadded base64 of SHA256(pub), as in OpenSSH.
 */
#ifndef VPN_KEYFILE_H
#define VPN_KEYFILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define KEYFILE_SEED_SIZE 32
#define KEYFILE_PUB_SIZE 32
#define KEYFILE_B64_KEY_SIZE 45        /**< base64 of 32 bytes (44 chars) + NUL. */
#define KEYFILE_FINGERPRINT_SIZE 51    /**< "SHA256:" + 43 chars + NUL. */
#define KEYFILE_PUBLIC_TEXT_SIZE 53    /**< "ed25519 " + 44 chars + NUL. */
#define KEYFILE_IP_SIZE 16             /**< Dotted-quad IPv4 + NUL. */
#define KEYFILE_KNOWN_HOST_LINE_SIZE (KEYFILE_IP_SIZE + KEYFILE_PUBLIC_TEXT_SIZE)
#define KEYFILE_KEY_TYPE "ed25519"

typedef struct
{
	char ip[KEYFILE_IP_SIZE];
	uint8_t pub[KEYFILE_PUB_SIZE];
} known_host_t;

/**
 * @brief Standard padded base64 encoding.
 * @param in Bytes.
 * @param len Number of bytes.
 * @param out Output text (NUL-terminated).
 * @param cap Size of out; at least 4 * ceil(len / 3) + 1.
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or cap too small.
 */
int KEYFILE_Base64Encode(const uint8_t* in, size_t len, char* out, size_t cap);

/**
 * @brief Strict standard padded base64 decoding (no whitespace, no trailing bytes).
 * @param in Text.
 * @param in_len Text length.
 * @param out Output bytes.
 * @param cap Size of out.
 * @param out_len Receives the decoded length.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for invalid text or cap too small.
 */
int KEYFILE_Base64Decode(const char* in, size_t in_len, uint8_t* out, size_t cap, size_t* out_len);

/**
 * @brief Decodes the base64 of exactly 32 bytes (a public key or a seed).
 * @param b64 NUL-terminated base64 text.
 * @param key Receives 32 bytes.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for bad text or a length other than 32.
 */
int KEYFILE_DecodeKey(const char* b64, uint8_t* key);

/**
 * @brief Loads an Ed25519 seed file and checks its permissions.
 * @param path File path.
 * @param expected_owner Required owner uid (0 for root in the programs).
 * @param seed Receives KEYFILE_SEED_SIZE bytes; zeroed on failure.
 * @return VPN_OK; VPN_EINVAL for NULL arguments, a non-regular file, a mode other than 0600 or a
 *         wrong owner; VPN_EIO when the file can't be opened or read; VPN_EPROTO for bad content.
 */
int KEYFILE_LoadSeed(const char* path, uid_t expected_owner, uint8_t* seed);

/**
 * @brief Writes a seed file with mode 0600 (one base64 line).
 * @param path File path.
 * @param seed KEYFILE_SEED_SIZE bytes.
 * @param overwrite false: fail if the file exists (O_EXCL). true: replace atomically.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EBUSY when the file exists and overwrite is
 *         false; VPN_EIO for any other write failure (a partial file is removed).
 */
int KEYFILE_SaveSeed(const char* path, const uint8_t* seed, bool overwrite);

/**
 * @brief Derives the Ed25519 public key of a seed (crypto_sign_seed_keypair).
 * @param seed KEYFILE_SEED_SIZE bytes.
 * @param pub Receives KEYFILE_PUB_SIZE bytes.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ECRYPTO on failure.
 */
int KEYFILE_PublicFromSeed(const uint8_t* seed, uint8_t* pub);

/**
 * @brief Formats `SHA256:<unpadded base64 of SHA256(pub)>`.
 * @param pub Public key.
 * @param out Output text.
 * @param cap Size of out (>= KEYFILE_FINGERPRINT_SIZE).
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or cap too small.
 */
int KEYFILE_Fingerprint(const uint8_t* pub, char* out, size_t cap);

/**
 * @brief Formats `ed25519 <base64 pub>`.
 * @param pub Public key.
 * @param out Output text.
 * @param cap Size of out (>= KEYFILE_PUBLIC_TEXT_SIZE).
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or cap too small.
 */
int KEYFILE_FormatPublic(const uint8_t* pub, char* out, size_t cap);

/**
 * @brief Parses one known_hosts line.
 * @param line Line text (no newline needed; surrounding whitespace is ignored).
 * @param out Receives the entry.
 * @return VPN_OK; VPN_EAGAIN for a blank or comment line; VPN_EINVAL for NULL arguments;
 *         VPN_EPROTO for a malformed line (bad IPv4, key type other than ed25519, bad key,
 *         extra fields).
 */
int KEYFILE_ParseKnownHostLine(const char* line, known_host_t* out);

/**
 * @brief Formats a known_hosts line `<ip> ed25519 <base64 pub>` (no newline).
 * @param ip Dotted-quad IPv4.
 * @param pub Public key.
 * @param out Output text.
 * @param cap Size of out (>= KEYFILE_KNOWN_HOST_LINE_SIZE).
 * @return VPN_OK, or VPN_EINVAL for NULL arguments, a bad IPv4 or cap too small.
 */
int KEYFILE_FormatKnownHostLine(const char* ip, const uint8_t* pub, char* out, size_t cap);

/**
 * @brief Looks up the key of an IPv4 in a known_hosts file.
 * @param path File path; a missing file counts as empty.
 * @param ip Dotted-quad IPv4 (compared as an address, not as text).
 * @param pub Receives the key when found.
 * @param found Receives whether an entry exists.
 * @return VPN_OK; VPN_EINVAL for NULL arguments or a bad ip; VPN_EIO when the file exists but
 *         can't be read; VPN_EPROTO when a line is malformed.
 */
int KEYFILE_FindKnownHost(const char* path, const char* ip, uint8_t* pub, bool* found);

/**
 * @brief Adds an entry, or replaces the entry of the same IPv4, keeping every other line
 *        verbatim. Written atomically; an existing file keeps its mode, a new file gets 0644.
 * @param path File path.
 * @param ip Dotted-quad IPv4.
 * @param pub Public key.
 * @return VPN_OK; VPN_EINVAL for NULL arguments or a bad ip; VPN_EIO when reading or writing
 *         fails; VPN_EPROTO when an existing line is malformed; VPN_ENOMEM.
 */
int KEYFILE_PutKnownHost(const char* path, const char* ip, const uint8_t* pub);

#endif /* VPN_KEYFILE_H */
