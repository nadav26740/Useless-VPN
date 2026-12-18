#include "vpn/offload.hpp"

#include "vpn/bytes.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>

namespace vpn::offload
{

namespace
{

constexpr std::size_t IP4_HEADER_MIN = 20;
constexpr std::size_t IP6_HEADER = 40;
constexpr std::size_t TCP_HEADER_MIN = 20;
constexpr std::size_t UDP_HEADER = 8;
constexpr std::uint8_t PROTO_TCP = 6;
constexpr std::uint8_t PROTO_UDP = 17;

// IPv4 header fields.
constexpr std::size_t IP4_TOTAL_LENGTH = 2;
constexpr std::size_t IP4_ID = 4;
constexpr std::size_t IP4_FRAGMENT = 6;
constexpr std::size_t IP4_PROTOCOL = 9;
constexpr std::size_t IP4_CHECKSUM = 10;
constexpr std::size_t IP4_SOURCE = 12;
constexpr std::uint16_t IP4_MORE_AND_OFFSET = 0x3FFF; // the MF flag and the fragment offset
constexpr std::uint16_t IP4_DONT_FRAGMENT = 0x4000;

// IPv6 header fields.
constexpr std::size_t IP6_PAYLOAD_LENGTH = 4;
constexpr std::size_t IP6_NEXT_HEADER = 6;
constexpr std::size_t IP6_SOURCE = 8;

// TCP header fields.
constexpr std::size_t TCP_SEQUENCE = 4;
constexpr std::size_t TCP_ACK = 8;
constexpr std::size_t TCP_DATA_OFFSET = 12;
constexpr std::size_t TCP_FLAGS = 13;
constexpr std::size_t TCP_CHECKSUM = 16;
constexpr std::uint8_t TCP_FIN = 0x01;
constexpr std::uint8_t TCP_PSH = 0x08;
constexpr std::uint8_t TCP_ACK_FLAG = 0x10;
constexpr std::uint8_t TCP_CWR = 0x80;

// UDP header fields.
constexpr std::size_t UDP_LENGTH = 4;
constexpr std::size_t UDP_CHECKSUM = 6;

/** Where the parts of an IP packet are. */
struct Layout
{
	std::size_t ip_header = 0; // also where the transport header starts
	std::uint8_t protocol = 0;
	bool ipv6 = false;
};

/** The layout of a TCP segment or a UDP datagram. */
struct SegmentLayout
{
	Layout ip;
	std::size_t headers = 0; // IP and TCP or UDP
	std::size_t payload = 0;

	[[nodiscard]] bool udp() const noexcept { return PROTO_UDP == ip.protocol; }
};

/** @return @p sum plus @p word with the end-around carry: one add and one add-with-carry. */
std::uint64_t add_word(std::uint64_t sum, std::uint64_t word) noexcept
{
	std::uint64_t out = 0;
	const bool carry = __builtin_add_overflow(sum, word, &out);

	return out + (carry ? 1U : 0U);
}

/** @return The next eight bytes of @p at as a host-order word. */
std::uint64_t load(const std::uint8_t* at) noexcept
{
	std::uint64_t word = 0;

	std::memcpy(&word, at, sizeof(word));
	return word;
}

/**
 * @brief Adds bytes to a one's complement sum, eight at a time in host byte order (RFC 1071 §2(B)).
 *        Every part but the last must have an even size, so the 16-bit words stay aligned.
 */
std::uint64_t add(std::uint64_t sum, std::span<const std::uint8_t> data) noexcept
{
	constexpr std::size_t WORD = sizeof(std::uint64_t);
	const std::uint8_t* at = data.data();
	std::size_t left = data.size();

	for (; 4 * WORD <= left; at += 4 * WORD, left -= 4 * WORD) // most of a packet
	{
		sum = add_word(sum, load(at));
		sum = add_word(sum, load(at + WORD));
		sum = add_word(sum, load(at + 2 * WORD));
		sum = add_word(sum, load(at + 3 * WORD));
	}
	for (; WORD <= left; at += WORD, left -= WORD)
	{
		sum = add_word(sum, load(at));
	}
	if (0 != left)
	{
		std::uint64_t word = 0; // the missing bytes count as zero

		std::memcpy(&word, at, left);
		sum = add_word(sum, word);
	}
	return sum;
}

/** @return The sum folded to 16 bits, in host byte order: store it with store(). */
std::uint16_t fold(std::uint64_t sum) noexcept
{
	constexpr std::uint64_t LOW32 = 0xFFFFFFFFU;
	constexpr std::uint64_t LOW16 = 0xFFFFU;

	sum = (sum & LOW32) + (sum >> 32U);
	sum = (sum & LOW32) + (sum >> 32U);
	sum = (sum & LOW16) + (sum >> 16U);
	sum = (sum & LOW16) + (sum >> 16U);
	return static_cast<std::uint16_t>(sum);
}

void store(std::uint8_t* at, std::uint16_t sum) noexcept
{
	std::memcpy(at, &sum, sizeof(sum));
}

/** @return The checksum of bytes whose checksum field is zero. */
std::uint16_t checksum(std::uint64_t sum) noexcept
{
	return static_cast<std::uint16_t>(~fold(sum));
}

/** @return The sum of the pseudo-header of a TCP or UDP packet (RFC 793, RFC 8200 §8.1). */
std::uint64_t pseudo_header(const std::uint8_t* packet, bool ipv6, std::uint8_t protocol,
                            std::size_t length) noexcept
{
	if (!ipv6)
	{
		std::array<std::uint8_t, 12> header{};

		std::memcpy(header.data(), packet + IP4_SOURCE, 8);
		header[9] = protocol;
		bytes::put(header.data() + 10, static_cast<std::uint16_t>(length));
		return add(0, header);
	}
	std::array<std::uint8_t, 40> header{};

	std::memcpy(header.data(), packet + IP6_SOURCE, 32);
	bytes::put(header.data() + 32, static_cast<std::uint32_t>(length));
	header[39] = protocol;
	return add(0, header);
}

/** @return The layout of an IP packet whose length field matches its size exactly. */
std::optional<Layout> ip_layout(std::span<const std::uint8_t> packet) noexcept
{
	const unsigned version = packet.empty() ? 0U : (packet[0] >> 4U);

	if (4 == version && IP4_HEADER_MIN <= packet.size())
	{
		const std::size_t header = std::size_t{ packet[0] & 0x0FU } * 4;

		if (IP4_HEADER_MIN > header || packet.size() < header ||
		    packet.size() != bytes::get<std::uint16_t>(packet.data() + IP4_TOTAL_LENGTH))
		{
			return std::nullopt;
		}
		return Layout{ header, packet[IP4_PROTOCOL], false };
	}
	if (6 == version && IP6_HEADER <= packet.size() &&
	    packet.size() == IP6_HEADER + bytes::get<std::uint16_t>(packet.data() + IP6_PAYLOAD_LENGTH))
	{
		return Layout{ IP6_HEADER, packet[IP6_NEXT_HEADER], true };
	}
	return std::nullopt;
}

/** @return true for an IPv4 fragment, whose transport header may be missing. */
bool is_fragment(std::span<const std::uint8_t> packet, const Layout& layout) noexcept
{
	return !layout.ipv6 &&
	       0 != (bytes::get<std::uint16_t>(packet.data() + IP4_FRAGMENT) & IP4_MORE_AND_OFFSET);
}

/** @return The layout of an unfragmented TCP segment or UDP datagram. */
std::optional<SegmentLayout> segment_layout(std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<Layout> ip = ip_layout(packet);

	if (!ip || is_fragment(packet, *ip))
	{
		return std::nullopt;
	}
	const std::span<const std::uint8_t> transport = packet.subspan(ip->ip_header);
	std::size_t header = 0;

	if (PROTO_TCP == ip->protocol && TCP_HEADER_MIN <= transport.size())
	{
		header = std::size_t{ transport[TCP_DATA_OFFSET] } / 16 * 4;
		if (TCP_HEADER_MIN > header)
		{
			return std::nullopt;
		}
	}
	else if (PROTO_UDP == ip->protocol && UDP_HEADER <= transport.size() &&
	         transport.size() == bytes::get<std::uint16_t>(transport.data() + UDP_LENGTH))
	{
		header = UDP_HEADER;
	}
	if (0 == header || transport.size() < header)
	{
		return std::nullopt;
	}
	return SegmentLayout{ *ip, ip->ip_header + header, transport.size() - header };
}

/** @brief Sets the IPv4 header checksum. */
void set_ip4_checksum(std::uint8_t* packet, std::size_t header) noexcept
{
	store(packet + IP4_CHECKSUM, 0);
	store(packet + IP4_CHECKSUM, checksum(add(0, { packet, header })));
}

/** @brief Sets the UDP checksum. Zero would mean "no checksum", so it's written as 0xFFFF. */
void set_udp_checksum(std::uint8_t* packet, std::size_t ip_header, std::size_t size,
                      bool ipv6) noexcept
{
	std::uint8_t* const udp = packet + ip_header;
	const std::size_t length = size - ip_header;

	store(udp + UDP_CHECKSUM, 0);
	const std::uint16_t sum =
	    checksum(add(pseudo_header(packet, ipv6, PROTO_UDP, length), { udp, length }));
	store(udp + UDP_CHECKSUM, (0 == sum) ? std::uint16_t{ 0xFFFF } : sum);
}

/** @return Whether the kernel's segmentation could give back exactly this packet. */
bool joinable(std::span<const std::uint8_t> packet, const SegmentLayout& segment) noexcept
{
	const std::uint8_t* const transport = packet.data() + segment.ip.ip_header;

	if (0 == segment.payload)
	{
		return false;
	}
	if (segment.udp())
	{
		return 0 != bytes::get<std::uint16_t>(transport + UDP_CHECKSUM);
	}
	// SYN, FIN, RST, URG, ECN or no ACK: the kernel sees it as it is.
	return TCP_ACK_FLAG == (transport[TCP_FLAGS] & static_cast<std::uint8_t>(~TCP_PSH));
}

/** @return true when the two ranges hold the same bytes. */
bool same(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b, std::size_t from,
          std::size_t to) noexcept
{
	return std::equal(a.begin() + static_cast<std::ptrdiff_t>(from),
	                  a.begin() + static_cast<std::ptrdiff_t>(to),
	                  b.begin() + static_cast<std::ptrdiff_t>(from));
}

} // namespace

VnetHeader VnetHeader::read(std::span<const std::uint8_t, VNET_HEADER_SIZE> in) noexcept
{
	VnetHeader header;

	header.flags = in[0];
	header.gso_type = in[1];
	std::memcpy(&header.hdr_len, in.data() + 2, 2);
	std::memcpy(&header.gso_size, in.data() + 4, 2);
	std::memcpy(&header.csum_start, in.data() + 6, 2);
	std::memcpy(&header.csum_offset, in.data() + 8, 2);
	return header;
}

void VnetHeader::write(std::span<std::uint8_t, VNET_HEADER_SIZE> out) const noexcept
{
	out[0] = flags;
	out[1] = gso_type;
	std::memcpy(out.data() + 2, &hdr_len, 2);
	std::memcpy(out.data() + 4, &gso_size, 2);
	std::memcpy(out.data() + 6, &csum_start, 2);
	std::memcpy(out.data() + 8, &csum_offset, 2);
}

Err complete_checksum(const VnetHeader& header, std::span<std::uint8_t> packet) noexcept
{
	if (0 == (header.flags & VnetHeader::NEEDS_CSUM))
	{
		return Err::ok;
	}
	const std::size_t start = header.csum_start;
	const std::size_t at = start + header.csum_offset;

	if (packet.size() < start || packet.size() < at + sizeof(std::uint16_t))
	{
		return Err::invalid;
	}
	// The field holds the pseudo-header's sum, so the sum from csum_start includes it. A result of
	// zero is sent as 0xFFFF, as the kernel does (zero means "no checksum" in UDP).
	const std::uint16_t sum = checksum(add(0, packet.subspan(start)));

	store(packet.data() + at, (0 == sum) ? std::uint16_t{ 0xFFFF } : sum);
	return Err::ok;
}

bool checksums_valid(std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<Layout> ip = ip_layout(packet);

	if (!ip || is_fragment(packet, *ip) ||
	    (!ip->ipv6 && 0 != checksum(add(0, packet.first(ip->ip_header)))))
	{
		return false;
	}
	const std::span<const std::uint8_t> transport = packet.subspan(ip->ip_header);

	if (PROTO_TCP == ip->protocol && TCP_HEADER_MIN <= transport.size())
	{
		return 0 == checksum(add(pseudo_header(packet.data(), ip->ipv6, PROTO_TCP, transport.size()),
		                         transport));
	}
	if (PROTO_UDP == ip->protocol && UDP_HEADER <= transport.size())
	{
		if (!ip->ipv6 && 0 == bytes::get<std::uint16_t>(transport.data() + UDP_CHECKSUM))
		{
			return true; // IPv4 UDP without a checksum
		}
		return 0 == checksum(add(pseudo_header(packet.data(), ip->ipv6, PROTO_UDP, transport.size()),
		                         transport));
	}
	return false;
}

Err GsoSplitter::start(const VnetHeader& header, std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<SegmentLayout> segment = segment_layout(packet);
	std::uint8_t type = header.gso_type;

	packet_ = {};
	offset_ = 0;
	index_ = 0;
	if (!segment || 0 == segment->payload || 0 == header.gso_size)
	{
		return Err::invalid;
	}
	std::uint8_t expected = VnetHeader::GSO_UDP_L4;
	if (!segment->udp())
	{
		type &= static_cast<std::uint8_t>(~VnetHeader::GSO_ECN); // a TCP flag
		expected = segment->ip.ipv6 ? VnetHeader::GSO_TCPV6 : VnetHeader::GSO_TCPV4;
	}
	if (expected != type)
	{
		return Err::invalid;
	}
	packet_ = packet;
	headers_ = segment->headers;
	ip_header_ = segment->ip.ip_header;
	gso_size_ = header.gso_size;
	ipv6_ = segment->ip.ipv6;
	udp_ = segment->udp();
	return Err::ok;
}

std::size_t GsoSplitter::next(std::span<std::uint8_t> out) noexcept
{
	if (packet_.empty() || packet_.size() - headers_ <= offset_)
	{
		return 0;
	}
	const std::size_t payload = packet_.size() - headers_;
	const std::size_t at = offset_;
	const std::size_t chunk = std::min(gso_size_, payload - at);
	const std::size_t size = headers_ + chunk;
	const bool first = 0 == index_;
	const bool last = payload == at + chunk;

	if (out.size() < size)
	{
		packet_ = {};
		return 0;
	}
	std::uint8_t* const segment = out.data();
	std::uint8_t* const transport = segment + ip_header_;

	std::memcpy(segment, packet_.data(), headers_);
	std::memcpy(segment + headers_, packet_.data() + headers_ + at, chunk);
	if (ipv6_)
	{
		bytes::put(segment + IP6_PAYLOAD_LENGTH, static_cast<std::uint16_t>(size - IP6_HEADER));
	}
	else
	{
		const auto id = bytes::get<std::uint16_t>(packet_.data() + IP4_ID);

		bytes::put(segment + IP4_TOTAL_LENGTH, static_cast<std::uint16_t>(size));
		bytes::put(segment + IP4_ID, static_cast<std::uint16_t>(id + index_));
		set_ip4_checksum(segment, ip_header_);
	}
	offset_ += chunk;
	++index_;
	if (udp_)
	{
		bytes::put(transport + UDP_LENGTH, static_cast<std::uint16_t>(size - ip_header_));
		set_udp_checksum(segment, ip_header_, size, ipv6_);
		return size;
	}
	// As tcp_gso_segment(): FIN and PSH only on the last segment, CWR only on the first.
	const auto sequence = bytes::get<std::uint32_t>(packet_.data() + ip_header_ + TCP_SEQUENCE);

	bytes::put(transport + TCP_SEQUENCE, static_cast<std::uint32_t>(sequence + at));
	if (!last)
	{
		transport[TCP_FLAGS] &= static_cast<std::uint8_t>(~(TCP_FIN | TCP_PSH));
	}
	if (!first)
	{
		transport[TCP_FLAGS] &= static_cast<std::uint8_t>(~TCP_CWR);
	}
	store(transport + TCP_CHECKSUM, 0);
	store(transport + TCP_CHECKSUM,
	      checksum(add(pseudo_header(segment, ipv6_, PROTO_TCP, size - ip_header_),
	                   { transport, size - ip_header_ })));
	return size;
}

std::size_t GsoSplitter::remaining() const noexcept
{
	const std::size_t payload = packet_.empty() ? 0 : packet_.size() - headers_;

	return (payload <= offset_) ? 0 : (payload - offset_ + gso_size_ - 1) / gso_size_;
}

/** A packet that could be joined. */
struct Coalescer::Segment
{
	SegmentLayout layout;
	std::uint32_t sequence = 0; // TCP
	bool push = false;          // TCP
};

Coalescer::Coalescer() : buffer_(VNET_HEADER_SIZE + MAX_SUPER_PACKET)
{
}

void Coalescer::stop_udp() noexcept
{
	take_udp_ = false;
}

bool Coalescer::continues(std::span<const std::uint8_t> packet, const Segment& segment) const noexcept
{
	const SegmentLayout& layout = segment.layout;
	const std::span<const std::uint8_t> head(buffer_.data() + VNET_HEADER_SIZE, headers_);
	const std::size_t ip = ip_header_;

	if (closed_ || ipv6_ != layout.ip.ipv6 || udp_ != layout.udp() || headers_ != layout.headers ||
	    ip != layout.ip.ip_header || gso_size_ < layout.payload ||
	    MAX_SUPER_PACKET < size_ + layout.payload || (udp_ && MAX_UDP_SEGMENTS <= count_))
	{
		return false;
	}
	if (ipv6_)
	{
		// Version, traffic class, flow label; then next header, hop limit, addresses.
		if (!same(head, packet, 0, IP6_PAYLOAD_LENGTH) ||
		    !same(head, packet, IP6_NEXT_HEADER, IP6_HEADER))
		{
			return false;
		}
	}
	else
	{
		const bool any_id =
		    udp_ &&
		    0 != (bytes::get<std::uint16_t>(head.data() + IP4_FRAGMENT) & IP4_DONT_FRAGMENT);
		const auto next_id =
		    static_cast<std::uint16_t>(bytes::get<std::uint16_t>(head.data() + IP4_ID) + count_);

		// Version, header length, TOS; fragment field, TTL, protocol; addresses, options.
		if (!same(head, packet, 0, IP4_TOTAL_LENGTH) ||
		    !same(head, packet, IP4_FRAGMENT, IP4_CHECKSUM) || !same(head, packet, IP4_SOURCE, ip) ||
		    (!any_id && bytes::get<std::uint16_t>(packet.data() + IP4_ID) != next_id))
		{
			return false;
		}
	}
	if (udp_)
	{
		return same(head, packet, ip, ip + UDP_LENGTH); // ports
	}
	// Ports; ACK number, data offset; window; urgent pointer and options.
	return next_sequence_ == segment.sequence && same(head, packet, ip, ip + TCP_SEQUENCE) &&
	       same(head, packet, ip + TCP_ACK, ip + TCP_FLAGS) &&
	       same(head, packet, ip + TCP_FLAGS + 1, ip + TCP_CHECKSUM) &&
	       same(head, packet, ip + TCP_CHECKSUM + 2, headers_);
}

bool Coalescer::add(std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<SegmentLayout> layout = segment_layout(packet);

	if (!layout || !joinable(packet, *layout) || (layout->udp() && !take_udp_))
	{
		return false;
	}
	Segment segment{ *layout, 0, false };
	if (!layout->udp())
	{
		const std::uint8_t* const tcp = packet.data() + layout->ip.ip_header;

		segment.sequence = bytes::get<std::uint32_t>(tcp + TCP_SEQUENCE);
		segment.push = 0 != (tcp[TCP_FLAGS] & TCP_PSH);
	}
	std::uint8_t* const open = buffer_.data() + VNET_HEADER_SIZE;

	if (0 != count_)
	{
		if (!continues(packet, segment) || !checksums_valid(packet))
		{
			return false;
		}
		std::memcpy(open + size_, packet.data() + headers_, layout->payload);
		size_ += layout->payload;
		++count_;
	}
	else
	{
		if (MAX_SUPER_PACKET < packet.size() || !checksums_valid(packet))
		{
			return false;
		}
		std::memcpy(open, packet.data(), packet.size());
		size_ = packet.size();
		headers_ = layout->headers;
		ip_header_ = layout->ip.ip_header;
		gso_size_ = layout->payload;
		ipv6_ = layout->ip.ipv6;
		udp_ = layout->udp();
		count_ = 1;
	}
	next_sequence_ = segment.sequence + static_cast<std::uint32_t>(layout->payload);
	push_ = segment.push;
	closed_ = push_ || gso_size_ > layout->payload;
	return true;
}

bool Coalescer::empty() const noexcept
{
	return 0 == count_;
}

std::size_t Coalescer::segments() const noexcept
{
	return count_;
}

std::size_t Coalescer::bytes() const noexcept
{
	// Each segment after the first lost its copy of the headers when it was joined.
	return (0 == count_) ? 0 : size_ + (count_ - 1) * headers_;
}

std::span<const std::uint8_t> Coalescer::finish() noexcept
{
	VnetHeader header;
	std::uint8_t* const packet = buffer_.data() + VNET_HEADER_SIZE;

	if (0 == count_)
	{
		return {};
	}
	if (1 < count_)
	{
		std::uint8_t* const transport = packet + ip_header_;
		const std::size_t checksum_at = udp_ ? UDP_CHECKSUM : TCP_CHECKSUM;
		const std::uint8_t tcp_type = ipv6_ ? VnetHeader::GSO_TCPV6 : VnetHeader::GSO_TCPV4;

		header.flags = VnetHeader::NEEDS_CSUM;
		header.gso_type = udp_ ? VnetHeader::GSO_UDP_L4 : tcp_type;
		header.hdr_len = static_cast<std::uint16_t>(headers_);
		header.gso_size = static_cast<std::uint16_t>(gso_size_);
		header.csum_start = static_cast<std::uint16_t>(ip_header_);
		header.csum_offset = static_cast<std::uint16_t>(checksum_at);
		if (ipv6_)
		{
			bytes::put(packet + IP6_PAYLOAD_LENGTH, static_cast<std::uint16_t>(size_ - IP6_HEADER));
		}
		else
		{
			bytes::put(packet + IP4_TOTAL_LENGTH, static_cast<std::uint16_t>(size_));
			set_ip4_checksum(packet, ip_header_);
		}
		if (udp_)
		{
			bytes::put(transport + UDP_LENGTH, static_cast<std::uint16_t>(size_ - ip_header_));
		}
		if (push_)
		{
			transport[TCP_FLAGS] |= TCP_PSH;
		}
		// NEEDS_CSUM: the field holds the pseudo-header's sum, and the kernel adds the rest.
		store(transport + checksum_at, fold(pseudo_header(packet, ipv6_, udp_ ? PROTO_UDP : PROTO_TCP,
		                                                  size_ - ip_header_)));
	}
	header.write(std::span(buffer_).first<VNET_HEADER_SIZE>());
	count_ = 0;
	return { buffer_.data(), VNET_HEADER_SIZE + size_ };
}

} // namespace vpn::offload
