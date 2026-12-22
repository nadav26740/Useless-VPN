/**
 * @file key_exchange.hpp
 * @brief The TLS key exchange and the setting `post_quantum` (SRD/docs/02-protocol.md §4.1).
 */
#ifndef VPN_KEY_EXCHANGE_HPP
#define VPN_KEY_EXCHANGE_HPP

#include <cstdint>
#include <optional>
#include <string_view>

namespace vpn
{

/** How a session's TLS secret was agreed. */
enum class KeyExchange : std::uint8_t
{
	x25519,
	x25519mlkem768 /**< X25519 and ML-KEM-768 together: safe while either one holds. */
};

/** What a side allows. */
enum class PostQuantum : std::uint8_t
{
	optional, /**< X25519MLKEM768 when both sides have it, else X25519. */
	required, /**< Only X25519MLKEM768. */
	off       /**< Only X25519. */
};

/** @return `x25519` or `x25519mlkem768`, as in `status`. */
[[nodiscard]] const char* to_string(KeyExchange exchange) noexcept;

/** @return The mode as in the config files, e.g. `optional`. */
[[nodiscard]] const char* to_string(PostQuantum mode) noexcept;

/**
 * @brief Reads a mode.
 * @param name `optional`, `required` or `off`.
 * @return The mode, or nothing for any other text.
 */
[[nodiscard]] std::optional<PostQuantum> parse_post_quantum(std::string_view name) noexcept;

/** @return Whether the OpenSSL in use has X25519MLKEM768 (3.5 and later). Asked only once. */
[[nodiscard]] bool ml_kem_available() noexcept;

/**
 * @brief Tells what is wrong with a mode on this machine, for the check at startup.
 * @param mode The configured mode.
 * @param ml_kem Whether OpenSSL has X25519MLKEM768.
 * @return Text for the log, or nullptr when all is well. With PostQuantum::required the program must
 *         not start, otherwise it is only a warning.
 */
[[nodiscard]] const char* post_quantum_problem(PostQuantum mode, bool ml_kem) noexcept;

} // namespace vpn

#endif // VPN_KEY_EXCHANGE_HPP
