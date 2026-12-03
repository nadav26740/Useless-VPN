/**
 * @file keyfile.hpp
 * @brief Key and trust files: SRD/docs/04-config-and-control.md §3.
 *
 * Keys are written as standard padded base64. Seed files and known_hosts hold one entry per line,
 * and blank lines and lines starting with '#' are ignored.
 */
#ifndef VPN_KEYFILE_HPP
#define VPN_KEYFILE_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace vpn::keyfile
{

inline constexpr std::size_t KEY_TEXT_SIZE = 44; /**< Length of a 32-byte key in base64. */

/** One known_hosts entry. */
struct KnownHost
{
	std::string ip;
	crypto::PublicKey key{};
};

/**
 * @brief Cuts the first line off a text.
 * @param rest Text. Loses the line and its newline.
 * @return The line without its newline. Empty when the text is empty.
 */
std::string_view next_line(std::string_view& rest);

/**
 * @brief Appends the base64 of a key to a text.
 * @param text Text. For a secret key, reserve the final size first, so growing leaves no copy.
 * @param key Public key or seed.
 */
void append_key(std::string& text, std::span<const std::uint8_t, crypto::KEY_SIZE> key);

/**
 * @brief Strictly decodes the base64 of a key: no whitespace, missing padding or stray bits.
 * @param text Exactly KEY_TEXT_SIZE characters.
 * @param key Receives the key. Unchanged on failure.
 * @return Err::ok or Err::protocol.
 */
Err decode_key(std::string_view text, std::span<std::uint8_t, crypto::KEY_SIZE> key) noexcept;

/**
 * @brief Formats a public key as `ed25519 <base64>`.
 * @param key Public key.
 * @return The text.
 */
std::string public_text(const crypto::PublicKey& key);

/**
 * @brief Formats a public key's fingerprint the way OpenSSH does: `SHA256:<unpadded base64>`.
 * @param key Public key.
 * @return The text, or an empty string when OpenSSL fails.
 */
std::string fingerprint(const crypto::PublicKey& key);

/**
 * @brief Loads an Ed25519 seed. Symlinks are refused.
 * @param path File path.
 * @param owner Required owner: 0 in the programs.
 * @param seed Receives the seed. Unchanged on failure.
 * @return Err::ok; Err::io when the file can't be read; Err::invalid when it isn't a regular file
 *         with mode 0600 and that owner; Err::protocol when it doesn't hold exactly one key.
 */
Err load_seed(const std::string& path, uid_t owner, crypto::SecretKey& seed);

/**
 * @brief Checks whether save_secret() may create or replace a file.
 * @param path File path.
 * @param overwrite Whether an existing file may be replaced.
 * @return Err::ok; Err::busy when the file exists and overwrite is false; Err::invalid when the
 *         existing file isn't a regular file of the current user; Err::io when it can't be checked.
 */
Err check_secret_path(const std::string& path, bool overwrite);

/**
 * @brief Writes a file that holds a secret, with mode 0600.
 * @param path File path.
 * @param text Contents.
 * @param overwrite Whether an existing file may be replaced.
 * @return Err::ok, the errors of check_secret_path(), or Err::io when writing fails. On failure an
 *         existing file is unchanged.
 */
Err save_secret(const std::string& path, std::string_view text, bool overwrite);

/**
 * @brief Saves an Ed25519 seed with mode 0600.
 * @param path File path.
 * @param seed Seed.
 * @param overwrite Whether an existing file may be replaced.
 * @return As save_secret().
 */
Err save_seed(const std::string& path, const crypto::SecretKey& seed, bool overwrite);

/**
 * @brief Formats a known_hosts line: `<ip> ed25519 <base64>`, without a newline.
 * @param host Entry.
 * @return The text.
 */
std::string known_host_text(const KnownHost& host);

/**
 * @brief Parses a known_hosts line.
 * @param line Line without its newline.
 * @param host Receives the entry. Unchanged on failure.
 * @return Err::ok, Err::again for a blank line or a comment, or Err::protocol.
 */
Err parse_known_host(std::string_view line, KnownHost& host);

/**
 * @brief Looks up a server's key.
 * @param path known_hosts file. A missing file counts as empty.
 * @param ip Server IPv4.
 * @param key Receives the key, or nothing when the server isn't in the file or on failure.
 * @return Err::ok, Err::io when the file can't be read, or Err::protocol when a line is malformed.
 */
Err find_known_host(const std::string& path, std::string_view ip,
                    std::optional<crypto::PublicKey>& key);

/**
 * @brief Adds an entry, or replaces the one with the same IP. Every other line and the file's mode
 *        are kept. A new file gets mode 0644.
 * @param path known_hosts file.
 * @param host Entry.
 * @return Err::ok, Err::invalid when the IP isn't an IPv4 address, Err::io when the file can't be
 *         read or written, or Err::protocol when an existing line is malformed. On failure the file
 *         is unchanged.
 */
Err put_known_host(const std::string& path, const KnownHost& host);

} // namespace vpn::keyfile

#endif // VPN_KEYFILE_HPP
