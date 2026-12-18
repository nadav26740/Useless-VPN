/**
 * @file offload.hpp
 * @brief TCP and UDP segmentation and coalescing for a TUN device with offloads (IFF_VNET_HDR)
 *        (SRD/docs/09-server-architecture.md §5, SRD/docs/11-server-os-integration.md §2).
 *
 * With offloads the kernel puts a virtio-net header in front of every packet. A read can return a
 * "super-packet" of up to 64 KB, which GsoSplitter cuts into packets of at most the MTU before they
 * are sealed. A write can take one super-packet, which Coalescer builds from consecutive TCP segments
 * or UDP datagrams of one flow. On the wire every packet stays at most the MTU, so the peer never
 * knows. A segment here is one packet of a super-packet: a TCP segment or a whole UDP datagram.
 *
 * The packets here come from the kernel (split) or from an authenticated peer (coalesce), and both
 * are checked as untrusted input. The coalescer only joins segments whose checksums are right, so
 * a corrupt segment can never come out of the kernel's segmentation with a correct checksum.
 */
#ifndef VPN_OFFLOAD_HPP
#define VPN_OFFLOAD_HPP

#include "vpn/error.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace vpn::offload
{

/** Size of struct virtio_net_hdr, which the TUN device puts in front of each packet. */
inline constexpr std::size_t VNET_HEADER_SIZE = 10;
/** Largest IP packet Coalescer makes, without the virtio-net header. */
inline constexpr std::size_t MAX_SUPER_PACKET = 65535;
/** Most datagrams in one UDP super-packet: what the kernel's own GRO joins (UDP_GRO_CNT_MAX). */
inline constexpr std::size_t MAX_UDP_SEGMENTS = 64;
/** Room for any packet a TUN device with offloads reads: IPv6 doesn't count its fixed header. */
inline constexpr std::size_t MAX_SUPER_READ = MAX_SUPER_PACKET + 40;

/** The virtio-net header (linux/virtio_net.h), in host byte order like the kernel uses it. */
struct VnetHeader
{
	static constexpr std::uint8_t NEEDS_CSUM = 1; /**< The checksum at csum_start/offset is partial. */
	static constexpr std::uint8_t GSO_NONE = 0;
	static constexpr std::uint8_t GSO_TCPV4 = 1;
	static constexpr std::uint8_t GSO_TCPV6 = 4;
	static constexpr std::uint8_t GSO_UDP_L4 = 5; /**< UDP datagrams of one size, IPv4 or IPv6. */
	static constexpr std::uint8_t GSO_ECN = 0x80; /**< Flag on gso_type: the sender uses ECN. */

	std::uint8_t flags = 0;
	std::uint8_t gso_type = GSO_NONE;
	std::uint16_t hdr_len = 0;     /**< Length of the IP and TCP or UDP headers. */
	std::uint16_t gso_size = 0;    /**< Payload bytes per segment. */
	std::uint16_t csum_start = 0;  /**< Where the checksummed part starts. */
	std::uint16_t csum_offset = 0; /**< Where the checksum is, from csum_start. */

	/**
	 * @brief Reads a header.
	 * @param in At least VNET_HEADER_SIZE bytes.
	 * @return The header.
	 */
	[[nodiscard]] static VnetHeader read(std::span<const std::uint8_t, VNET_HEADER_SIZE> in) noexcept;

	/**
	 * @brief Writes this header.
	 * @param out VNET_HEADER_SIZE bytes.
	 */
	void write(std::span<std::uint8_t, VNET_HEADER_SIZE> out) const noexcept;
};

/**
 * @brief Completes the checksum of a packet the kernel marked NEEDS_CSUM: the field holds the sum of
 *        the pseudo-header, and the sum of everything from csum_start is added to it.
 * @param header The packet's virtio-net header. Without NEEDS_CSUM nothing is done.
 * @param packet The IP packet, changed in place.
 * @return Err::ok, or Err::invalid when the checksum position is outside the packet.
 */
Err complete_checksum(const VnetHeader& header, std::span<std::uint8_t> packet) noexcept;

/**
 * @brief Checks the checksum of a TCP or UDP packet the normal way, without offloads.
 * @param packet IPv4 or IPv6 packet. IPv4 header options are allowed.
 * @return true when the IPv4 header checksum (if any) and the TCP or UDP checksum are right.
 */
[[nodiscard]] bool checksums_valid(std::span<const std::uint8_t> packet) noexcept;

/** Cuts one TCP or UDP super-packet into packets of at most hdr_len + gso_size bytes. */
class GsoSplitter
{
public:
	/**
	 * @brief Takes a super-packet read from the TUN device. It must stay unchanged and alive until
	 *        next() returns 0.
	 * @param header Its virtio-net header, gso_type TCPV4 or TCPV6, with or without GSO_ECN, or
	 *        UDP_L4.
	 * @param packet The IP packet: IPv4 (options allowed) or IPv6 (TCP or UDP right after the fixed
	 *        header).
	 * @return Err::ok; Err::invalid when the header and the packet don't make a super-packet with at
	 *         least one byte of payload. Then next() returns 0.
	 */
	Err start(const VnetHeader& header, std::span<const std::uint8_t> packet) noexcept;

	/**
	 * @brief Writes the next segment, with its lengths, IPv4 ID, checksums, and for TCP its sequence
	 *        number and flags, set as if the sender had sent it alone.
	 * @param out Room for the segment.
	 * @return The segment's size, or 0 when none is left. When @p out is too small, 0 too, and the
	 *         rest of the super-packet is dropped.
	 */
	[[nodiscard]] std::size_t next(std::span<std::uint8_t> out) noexcept;

	/** @return Segments next() has still to write. */
	[[nodiscard]] std::size_t remaining() const noexcept;

private:
	std::span<const std::uint8_t> packet_;
	std::size_t headers_ = 0;    // IP and TCP or UDP headers
	std::size_t ip_header_ = 0;  // IP header alone
	std::size_t gso_size_ = 0;
	std::size_t offset_ = 0;     // of the next segment's payload, from the end of the headers
	std::size_t index_ = 0;      // of the next segment
	bool ipv6_ = false;
	bool udp_ = false;
};

/**
 * Joins consecutive packets of one TCP or UDP flow into one super-packet, as the kernel's GRO would.
 * Only packets that carry data, have right checksums and continue the open packet are joined: same
 * addresses, ports and IP fields, and a payload no bigger than the first one's. A shorter payload
 * closes the packet.
 *
 * - TCP: ACK and no other flag but PSH, the same ACK number, window and options, the next sequence
 *   number and the next IPv4 ID. PSH closes the packet.
 * - UDP: a checksum (without one the kernel would add it to every datagram), at most
 *   MAX_UDP_SEGMENTS. The IPv4 ID must be the next one, unless DF is set: then it has no meaning
 *   (RFC 6864 §4.1), many senders leave it 0, and the datagrams leave the kernel with a counted ID.
 */
class Coalescer
{
public:
	/** @throws std::bad_alloc when its 64 KB buffer can't be allocated. */
	Coalescer();

	/** @brief Takes no more UDP packets, for a kernel that can't segment them. An open one stays. */
	void stop_udp() noexcept;

	/**
	 * @brief Copies a packet into the open super-packet, or starts one with it when none is open.
	 * @param packet An IP packet.
	 * @return true when it was taken. false when it doesn't continue the open packet, or can't be
	 *         joined at all: then finish() the open packet, if any, and add() it again or write it
	 *         alone.
	 */
	[[nodiscard]] bool add(std::span<const std::uint8_t> packet) noexcept;

	/** @return true when no packet is open. */
	[[nodiscard]] bool empty() const noexcept;

	/** @return How many segments the open packet holds. */
	[[nodiscard]] std::size_t segments() const noexcept;

	/**
	 * @return The bytes of the open packet's segments as they were added: what the kernel's
	 *         segmentation gives back. 0 when no packet is open.
	 */
	[[nodiscard]] std::size_t bytes() const noexcept;

	/**
	 * @brief Closes the open packet and makes it ready to write. With one segment it is that segment,
	 *        unchanged, after a GSO_NONE header.
	 * @return The virtio-net header and the packet, valid until the next add(). Empty when no packet
	 *         was open.
	 */
	[[nodiscard]] std::span<const std::uint8_t> finish() noexcept;

private:
	struct Segment;

	/** @return Whether a packet continues the open one. Its checksums aren't looked at. */
	[[nodiscard]] bool continues(std::span<const std::uint8_t> packet,
	                             const Segment& segment) const noexcept;

	std::vector<std::uint8_t> buffer_; // virtio-net header, then the packet
	std::size_t size_ = 0;             // of the packet
	std::size_t headers_ = 0;
	std::size_t ip_header_ = 0;
	std::size_t gso_size_ = 0;
	std::size_t count_ = 0;
	std::uint32_t next_sequence_ = 0; // TCP
	bool take_udp_ = true;
	bool ipv6_ = false;
	bool udp_ = false;
	bool closed_ = false;
	bool push_ = false;
};

} // namespace vpn::offload

#endif // VPN_OFFLOAD_HPP
