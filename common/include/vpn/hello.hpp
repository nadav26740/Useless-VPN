/**
 * @file hello.hpp
 * @brief The payloads of HELLO and WELCOME, which open a version 3 session
 *        (SRD/docs/02-protocol.md §4.6).
 *
 * @code
 * Hello hello = own_hello("0.9.6");         // client
 * Err err = add_reserved(hello);
 *
 * Welcome welcome;                          // server, after decoding hello
 * if (Err::ok == choose(hello, welcome)) { welcome.tunnel = ...; err = add_reserved(welcome); }
 *
 * if (!is_answer(welcome, hello)) { ... }   // client: a protocol error
 * @endcode
 */
#ifndef VPN_HELLO_HPP
#define VPN_HELLO_HPP

#include "vpn/error.hpp"
#include "vpn/key_exchange.hpp"
#include "vpn/protocol.hpp"
#include "vpn/tun_config.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace vpn
{

/** UDP packet ciphers. A peer can offer numbers that aren't listed here. */
enum class UdpCipher : std::uint8_t
{
	aes_256_gcm = 1
};

/** Ways to make new UDP keys. A peer can offer numbers that aren't listed here. */
enum class RekeyMethod : std::uint8_t
{
	x25519 = 1 /**< 2 is reserved for X25519 with ML-KEM-768. */
};

/** A field without meaning, which the receiver must ignore. Decoding never fills it in. */
struct ReservedField
{
	static constexpr std::size_t MAX_SIZE = 16;

	std::uint16_t number = proto::RESERVED_FIELD_FIRST; /**< RESERVED_FIELD_FIRST to _LAST. */
	std::vector<std::uint8_t> value;                    /**< At most MAX_SIZE bytes. */
};

/** What a client offers. The lists hold 1 to MAX_LIST entries, best first. */
struct Hello
{
	static constexpr std::size_t MAX_LIST = 32;

	std::string software_version; /**< Only for logs and status. Empty means not sent. */
	std::uint64_t features = 0;
	std::vector<UdpCipher> udp_ciphers;
	std::vector<RekeyMethod> rekey_methods;
	std::uint16_t max_frame_body = proto::MAX_FRAME_BODY; /**< At least MAX_FRAME_BODY. */
	std::optional<ReservedField> reserved;
};

/** What the server chose, and the client's tunnel settings. */
struct Welcome
{
	std::string software_version; /**< Only for logs and status. Empty means not sent. */
	std::uint64_t features = 0;
	UdpCipher udp_cipher = UdpCipher::aes_256_gcm;
	RekeyMethod rekey_method = RekeyMethod::x25519;
	std::uint16_t max_frame_body = proto::MAX_FRAME_BODY; /**< At least MAX_FRAME_BODY. */
	TunConfig tunnel;
	std::optional<ReservedField> reserved;
};

/** What is known about the other side of a session, for logs and status. */
struct PeerInfo
{
	proto::Version protocol = proto::Version::v2;
	std::string software_version; /**< Empty in version 2, or when the peer didn't send it. */
	KeyExchange key_exchange = KeyExchange::x25519; /**< Agreed by TLS, in every version. */
};

/**
 * @brief Checks a software version.
 * @param text 1 to 32 characters from [0-9A-Za-z.+-].
 * @return Whether HELLO and WELCOME may carry it.
 */
[[nodiscard]] bool is_software_version(std::string_view text) noexcept;

/**
 * @brief Everything this program supports, without reserved values.
 * @param software_version Own version, see is_software_version().
 * @return A HELLO to complete with add_reserved().
 */
Hello own_hello(std::string_view software_version);

/**
 * @brief Adds the random values that keep the peer's "ignore what you don't know" tested: one
 *        field, and one entry in each list. Call it once per message.
 * @param hello Message to change.
 * @return Err::ok, or Err::crypto when the system has no randomness.
 */
Err add_reserved(Hello& hello);

/** @copydoc add_reserved(Hello&) WELCOME has no lists, so it gets only the field. */
Err add_reserved(Welcome& welcome);

/**
 * @brief Server: picks the features both sides have, and the client's best cipher and rekey
 *        method that this program supports.
 * @param offer The client's HELLO.
 * @param out Receives the three choices. Unchanged on failure.
 * @return Err::ok, or Err::unsupported when one of the lists has nothing in common.
 */
Err choose(const Hello& offer, Welcome& out) noexcept;

/**
 * @brief Client: checks that the server chose only what was offered.
 * @param welcome The server's choices.
 * @param offer The own HELLO.
 * @return False when it's a protocol error.
 */
[[nodiscard]] bool is_answer(const Welcome& welcome, const Hello& offer) noexcept;

/**
 * @brief Encodes a payload.
 * @param hello Message to encode.
 * @param out The payload is appended to it. Unchanged on failure.
 * @return Err::ok, or Err::invalid when a value is outside the range given in the struct.
 */
Err encode(const Hello& hello, std::vector<std::uint8_t>& out);

/** @copydoc encode(const Hello&, std::vector<std::uint8_t>&) */
Err encode(const Welcome& welcome, std::vector<std::uint8_t>& out);

/**
 * @brief Decodes a payload. Unknown fields are skipped, unknown list entries are kept.
 * @param in The whole payload.
 * @param out Receives the message. Unchanged on failure.
 * @param unsupported Receives the number of the unknown critical field for Err::unsupported.
 * @return Err::ok, Err::protocol for a malformed payload, or Err::unsupported when a field that
 *         isn't known here is marked critical.
 */
Err decode(std::span<const std::uint8_t> in, Hello& out, std::uint16_t& unsupported);

/** @copydoc decode(std::span<const std::uint8_t>, Hello&, std::uint16_t&) */
Err decode(std::span<const std::uint8_t> in, Welcome& out, std::uint16_t& unsupported);

} // namespace vpn

#endif // VPN_HELLO_HPP
