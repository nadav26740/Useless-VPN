/**
 * @file control_msg.hpp
 * @brief The control messages of protocol versions 2 and 3 and their wire format
 *        (SRD/docs/02-protocol.md §6 and §9).
 *
 * @code
 * std::vector<std::uint8_t> wire;
 * Err err = ctrl::encode({ 0, ctrl::Close{ ctrl::Code::shutdown } }, wire);
 *
 * ctrl::Message message;
 * if (Err::ok == ctrl::decode(wire, message))
 * {
 *     if (const auto* close = std::get_if<ctrl::Close>(&message.body)) { ... }
 * }
 * @endcode
 */
#ifndef VPN_CONTROL_MSG_HPP
#define VPN_CONTROL_MSG_HPP

#include "vpn/error.hpp"
#include "vpn/hello.hpp"
#include "vpn/protocol.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace vpn::ctrl
{

/** Message types. 0x03 is unused since protocol version 2. */
enum class Type : std::uint8_t
{
	heartbeat = 0x01,
	pong = 0x02,
	tun_config = 0x04, /**< Version 2 only. */
	rekey = 0x05,
	rekey_ack = 0x06,
	udp_register = 0x07,
	udp_register_ack = 0x08,
	udp_probe = 0x09,
	udp_probe_pong = 0x0A,
	fallback_notice = 0x0B,
	error = 0x0C,
	close = 0x0D,
	hello = 0x10,  /**< Version 3 only. */
	welcome = 0x11 /**< Version 3 only. */
};

/** Reasons in ERROR and CLOSE. A received code can also be a number that isn't listed here. */
enum class Code : std::uint16_t
{
	normal = 0x0000, /**< CLOSE only. */
	auth_failed = 0x0003,
	no_address = 0x0004,
	protocol_error = 0x0005,
	udp_unavailable = 0x0006, /**< Refuses a UDP_REGISTER. */
	rekey_failed = 0x0007,    /**< Refuses a REKEY. */
	shutdown = 0x0008,
	timeout = 0x0009,
	server_busy = 0x000A,
	internal = 0x000B,
	revoked = 0x000C,
	unsupported = 0x000D /**< Version 3 only. */
};

enum class Channel
{
	tcp,
	udp
};

using PublicKey = std::array<std::uint8_t, 32>;

struct Heartbeat
{
};

struct Pong
{
};

struct Rekey
{
	std::uint8_t new_key_id = 0;
	PublicKey eph_pub{};
};

struct RekeyAck
{
	std::uint8_t new_key_id = 0;
	PublicKey eph_pub{};
};

struct UdpRegister
{
};

struct UdpRegisterAck
{
};

struct UdpProbe
{
	std::uint64_t nonce = 0;
};

struct UdpProbePong
{
	std::uint64_t nonce = 0;
};

struct FallbackNotice
{
	std::uint16_t reason = 0; /**< 0 when the user turned UDP off. */
};

struct Error
{
	Code code = Code::internal;
	std::string text; /**< Only the first 255 bytes are sent. */
};

struct Close
{
	Code reason = Code::normal;
};

/**
 * What decoding gives in version 3 for a well-formed message that needs something unknown here.
 * SRD/docs/02-protocol.md §4.6 and §6 say how to react. It is never sent.
 */
struct Unsupported
{
	Type type{};             /**< The message's type, which can be a number that isn't listed. */
	std::uint16_t field = 0; /**< The critical field of a HELLO or WELCOME. 0: the type itself. */
};

/** The contents of a message. All but the last are in the order of enum Type. */
using Body = std::variant<Heartbeat, Pong, TunConfig, Rekey, RekeyAck, UdpRegister, UdpRegisterAck,
                          UdpProbe, UdpProbePong, FallbackNotice, Error, Close, Hello, Welcome,
                          Unsupported>;

struct Message
{
	std::uint32_t request_id = 0; /**< 0 for messages that are neither a request nor a reply. */
	Body body;
};

/**
 * @brief Finds the type of a message.
 * @param body Contents of the message.
 * @return Its wire type.
 */
Type type_of(const Body& body) noexcept;

/**
 * @brief Tells whether a message type may travel on a channel.
 * @param type Type of a decoded message.
 * @param channel Channel it arrived on.
 * @return False when it's a protocol error on TCP, or must be dropped on UDP.
 */
[[nodiscard]] constexpr bool is_allowed(Type type, Channel channel) noexcept
{
	const bool is_probe = Type::udp_probe == type || Type::udp_probe_pong == type;

	return is_probe == (Channel::udp == channel);
}

/**
 * @brief Encodes a message.
 * @param message Message to encode.
 * @param out Receives the encoded message in place of its old contents. Empty on failure.
 * @return Err::ok, or Err::invalid when a value in TunConfig, Hello or Welcome is out of
 *         range, or for Unsupported.
 */
Err encode(const Message& message, std::vector<std::uint8_t>& out);

/**
 * @brief Decodes a message.
 * @param in Exactly one message.
 * @param out Receives the message. Unchanged on failure.
 * @param version Version of the connection. It decides which types are known.
 * @return Err::ok, or Err::protocol for a wrong length or a malformed payload. An unknown type is
 *         Err::protocol in version 2, and gives an Unsupported body in version 3.
 */
Err decode(std::span<const std::uint8_t> in, Message& out,
           proto::Version version = proto::Version::v2);

/**
 * @brief Protocol name of a message type, for logs.
 * @param type Message type.
 * @return E.g. "UDP_PROBE". "UNKNOWN" for a value that isn't listed.
 */
const char* to_string(Type type) noexcept;

/**
 * @brief Protocol name of a code, for logs.
 * @param code Error or close code.
 * @return E.g. "AUTH_FAILED". "UNKNOWN" for a value that isn't listed.
 */
const char* to_string(Code code) noexcept;

} // namespace vpn::ctrl

#endif // VPN_CONTROL_MSG_HPP
