/**
 * @file packet.hpp
 * @brief Encrypted UDP packets (SRD/docs/02-protocol.md §5), sealed and opened in place.
 */
#ifndef VPN_PACKET_HPP
#define VPN_PACKET_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"
#include "vpn/keys.hpp"

#include <cstdint>

namespace vpn
{

/** What a packet holds. The values are the flags byte on the wire. */
enum class PacketKind : std::uint8_t
{
	control = 0x00, /**< Control message. */
	tunnel = 0x01   /**< IP packet. */
};

/** Seals and opens the packets of one session. It never allocates memory. */
class PacketCodec
{
public:
	/**
	 * @brief Creates a codec.
	 * @param keys Keys of the session. They must outlive the codec.
	 */
	explicit PacketCodec(SessionKeys& keys) noexcept;

	/**
	 * @brief Encrypts a packet: adds the header, the tag and takes the next counter.
	 * @param buffer Plaintext, with HEADER_SIZE bytes of headroom and TAG_SIZE of tailroom.
	 * @param kind What the plaintext is.
	 * @return Err::ok; Err::invalid without keys or room; Err::closed at the counter limit (the
	 *         session must reconnect); Err::crypto. After a failure the buffer's contents are lost,
	 *         and it must never be sent.
	 */
	Err seal(PacketBuffer& buffer, PacketKind kind) noexcept;

	/**
	 * @brief Checks and decrypts a packet. The buffer then holds only the plaintext.
	 * @param buffer Packet without its session_id.
	 * @param now_ms Monotonic time in milliseconds.
	 * @param kind Receives what the plaintext is.
	 * @return Err::ok; Err::protocol for a short packet or a reserved flag; Err::invalid for an
	 *         unknown key_id or a replayed or too old counter; Err::crypto when the packet isn't
	 *         authentic. After a failure the buffer's contents are lost.
	 */
	Err open(PacketBuffer& buffer, std::uint64_t now_ms, PacketKind& kind) noexcept;

private:
	SessionKeys& keys_;
};

} // namespace vpn

#endif // VPN_PACKET_HPP
