/**
 * @file framing.hpp
 * @brief Frames inside TLS and the session_id of UDP datagrams (SRD/docs/02-protocol.md §2, §3).
 */
#ifndef VPN_FRAMING_HPP
#define VPN_FRAMING_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"
#include "vpn/protocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace vpn
{

/** Length and type. */
inline constexpr std::size_t FRAME_HEADER_SIZE = proto::TCP_PREFIX_SIZE + 1;
/** The length on the wire also counts the type byte. */
inline constexpr std::size_t MAX_FRAME_CONTENT = proto::MAX_FRAME_BODY - 1;

/** One received frame. */
struct Frame
{
	std::uint8_t type = proto::FRAME_CONTROL; /**< FRAME_CONTROL or FRAME_DATA. */
	std::span<std::uint8_t> content;          /**< May be empty. */
};

/**
 * Splits the decrypted TLS byte stream of one connection into frames. The caller runs the loop, so
 * it can safely end the session between two frames:
 * @code
 * while (Err::ok == (err = framer.next(input, frame))) { handle(frame); }
 * @endcode
 */
class TcpFramer
{
public:
	/**
	 * @brief Takes the next frame from the stream.
	 * @param input Received bytes. The used ones are removed from its front.
	 * @param frame Receives the frame. Its content lies in input's memory or in the framer, and is
	 *              valid until the next call or until input's memory is reused.
	 * @return Err::ok with a frame; Err::again when all of input was used and the next frame isn't
	 *         complete yet; Err::protocol for a bad length or type. The connection must then be
	 *         closed, and every later call fails too.
	 */
	Err next(std::span<std::uint8_t>& input, Frame& frame) noexcept;

private:
	[[nodiscard]] bool header_valid() const noexcept;

	std::array<std::uint8_t, FRAME_HEADER_SIZE> header_{};
	std::size_t header_size_ = 0;
	std::array<std::uint8_t, MAX_FRAME_CONTENT> content_{};
	std::size_t content_size_ = 0;
	bool failed_ = false;
};

/**
 * @brief Writes a frame header in front of the buffer's data.
 * @param buffer Frame content.
 * @param type FRAME_CONTROL or FRAME_DATA.
 * @return Err::ok, or Err::invalid for a bad type, too much content or too little headroom. The
 *         buffer is unchanged after a failure.
 */
Err push_frame_header(PacketBuffer& buffer, std::uint8_t type) noexcept;

/**
 * @brief Writes the session_id in front of an encrypted packet.
 * @param buffer Encrypted packet.
 * @param session_id The session_id from TUN_CONFIG.
 * @return Err::ok, or Err::invalid when the headroom is too small.
 */
Err push_session_id(PacketBuffer& buffer, std::uint32_t session_id) noexcept;

/**
 * @brief Reads the session_id of a datagram and removes it from the buffer.
 * @param buffer Received datagram.
 * @param session_id Receives the session_id.
 * @return Err::ok, or Err::protocol when the datagram is too short.
 */
Err pull_session_id(PacketBuffer& buffer, std::uint32_t& session_id) noexcept;

} // namespace vpn

#endif // VPN_FRAMING_HPP
