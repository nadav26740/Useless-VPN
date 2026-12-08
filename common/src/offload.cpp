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
constexpr std::size_t UDP_CHECKSUM = 6;
constexpr std::uint8_t TCP_FIN = 0x01;
constexpr std::uint8_t TCP_PSH = 0x08;
constexpr std::uint8_t TCP_ACK_FLAG = 0x10;
constexpr std::uint8_t TCP_CWR = 0x80;

/** Where the parts of an IP packet are. */
struct Layout
{
	std::size_t ip_header = 0; // also where the transport header starts
	std::uint8_t protocol = 0;
	bool ipv6 = false;
};

/** A TCP segment's layout. */
struct TcpLayout
{
	Layout ip;
	std::size_t headers = 0; // IP and TCP
	std::size_t payload = 0;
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

/** @return The layout of an unfragmented TCP segment. */
std::optional<TcpLayout> tcp_layout(std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<Layout> ip = ip_layout(packet);

	if (!ip || PROTO_TCP != ip->protocol || is_fragment(packet, *ip) ||
	    packet.size() < ip->ip_header + TCP_HEADER_MIN)
	{
		return std::nullopt;
	}
	const std::size_t tcp_header = std::size_t{ packet[ip->ip_header + TCP_DATA_OFFSET] } / 16 * 4;
	const std::size_t headers = ip->ip_header + tcp_header;

	if (TCP_HEADER_MIN > tcp_header || packet.size() < headers)
	{
		return std::nullopt;
	}
	return TcpLayout{ *ip, headers, packet.size() - headers };
}

/** @brief Sets the IPv4 header checksum. */
void set_ip4_checksum(std::uint8_t* packet, std::size_t header) noexcept
{
	store(packet + IP4_CHECKSUM, 0);
	store(packet + IP4_CHECKSUM, checksum(add(0, { packet, header })));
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
	const auto type = static_cast<std::uint8_t>(header.gso_type & ~VnetHeader::GSO_ECN);
	const std::optional<TcpLayout> tcp = tcp_layout(packet);

	packet_ = {};
	offset_ = 0;
	index_ = 0;
	if (!tcp || 0 == tcp->payload || 0 == header.gso_size ||
	    (VnetHeader::GSO_TCPV4 == type) == tcp->ip.ipv6 ||
	    (VnetHeader::GSO_TCPV4 != type && VnetHeader::GSO_TCPV6 != type))
	{
		return Err::invalid;
	}
	packet_ = packet;
	headers_ = tcp->headers;
	ip_header_ = tcp->ip.ip_header;
	gso_size_ = header.gso_size;
	ipv6_ = tcp->ip.ipv6;
	return Err::ok;
}

std::size_t GsoSplitter::next(std::span<std::uint8_t> out) noexcept
{
	if (packet_.empty() || packet_.size() - headers_ <= offset_)
	{
		return 0;
	}
	const std::size_t payload = packet_.size() - headers_;
	const std::size_t chunk = std::min(gso_size_, payload - offset_);
	const std::size_t size = headers_ + chunk;
	const bool last = payload == offset_ + chunk;

	if (out.size() < size)
	{
		packet_ = {};
		return 0;
	}
	std::uint8_t* const segment = out.data();
	std::uint8_t* const tcp = segment + ip_header_;

	std::memcpy(segment, packet_.data(), headers_);
	std::memcpy(segment + headers_, packet_.data() + headers_ + offset_, chunk);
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
	// As tcp_gso_segment(): FIN and PSH only on the last segment, CWR only on the first.
	bytes::put(tcp + TCP_SEQUENCE,
	           static_cast<std::uint32_t>(bytes::get<std::uint32_t>(packet_.data() + ip_header_ +
	                                                                TCP_SEQUENCE) +
	                                      offset_));
	if (!last)
	{
		tcp[TCP_FLAGS] &= static_cast<std::uint8_t>(~(TCP_FIN | TCP_PSH));
	}
	if (0 != index_)
	{
		tcp[TCP_FLAGS] &= static_cast<std::uint8_t>(~TCP_CWR);
	}
	store(tcp + TCP_CHECKSUM, 0);
	store(tcp + TCP_CHECKSUM,
	      checksum(add(pseudo_header(segment, ipv6_, PROTO_TCP, size - ip_header_),
	                   { tcp, size - ip_header_ })));
	offset_ += chunk;
	++index_;
	return size;
}

std::size_t GsoSplitter::remaining() const noexcept
{
	const std::size_t payload = packet_.empty() ? 0 : packet_.size() - headers_;

	return (payload <= offset_) ? 0 : (payload - offset_ + gso_size_ - 1) / gso_size_;
}

TcpCoalescer::TcpCoalescer() : buffer_(VNET_HEADER_SIZE + MAX_SUPER_PACKET)
{
}

bool TcpCoalescer::add(std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<TcpLayout> tcp = tcp_layout(packet);

	if (!tcp || 0 == tcp->payload ||
	    TCP_ACK_FLAG != (packet[tcp->ip.ip_header + TCP_FLAGS] & static_cast<std::uint8_t>(~TCP_PSH)))
	{
		return false; // SYN, FIN, RST, URG, ECN or no ACK: the kernel sees it as it is
	}
	const std::uint8_t* const tcp_header = packet.data() + tcp->ip.ip_header;
	const auto sequence = bytes::get<std::uint32_t>(tcp_header + TCP_SEQUENCE);
	const bool push = 0 != (tcp_header[TCP_FLAGS] & TCP_PSH);
	std::uint8_t* const open = buffer_.data() + VNET_HEADER_SIZE;

	if (0 != count_)
	{
		const std::span<const std::uint8_t> head(open, headers_);
		const std::size_t ip = ip_header_;
		const bool continues =
		    !closed_ && ipv6_ == tcp->ip.ipv6 && headers_ == tcp->headers && ip == tcp->ip.ip_header &&
		    tcp->payload <= gso_size_ && MAX_SUPER_PACKET >= size_ + tcp->payload &&
		    next_sequence_ == sequence &&
		    // IPv6: version, traffic class, flow label; then next header, hop limit, addresses.
		    // IPv4: version, header length, TOS; fragment field, TTL, protocol; addresses, options.
		    (ipv6_ ? same(head, packet, 0, IP6_PAYLOAD_LENGTH) &&
		                 same(head, packet, IP6_NEXT_HEADER, IP6_HEADER)
		           : same(head, packet, 0, IP4_TOTAL_LENGTH) &&
		                 same(head, packet, IP4_FRAGMENT, IP4_CHECKSUM) &&
		                 same(head, packet, IP4_SOURCE, ip) &&
		                 static_cast<std::uint16_t>(bytes::get<std::uint16_t>(open + IP4_ID) + count_) ==
		                     bytes::get<std::uint16_t>(packet.data() + IP4_ID)) &&
		    // Ports; ACK number, data offset; window; urgent pointer and options.
		    same(head, packet, ip, ip + TCP_SEQUENCE) &&
		    same(head, packet, ip + TCP_ACK, ip + TCP_FLAGS) &&
		    same(head, packet, ip + TCP_FLAGS + 1, ip + TCP_CHECKSUM) &&
		    same(head, packet, ip + TCP_CHECKSUM + 2, headers_);

		if (!continues || !checksums_valid(packet))
		{
			return false;
		}
		std::memcpy(open + size_, packet.data() + headers_, tcp->payload);
		size_ += tcp->payload;
		++count_;
		next_sequence_ += static_cast<std::uint32_t>(tcp->payload);
		push_ = push;
		closed_ = push || gso_size_ > tcp->payload;
		return true;
	}
	if (MAX_SUPER_PACKET < packet.size() || !checksums_valid(packet))
	{
		return false;
	}
	std::memcpy(open, packet.data(), packet.size());
	size_ = packet.size();
	headers_ = tcp->headers;
	ip_header_ = tcp->ip.ip_header;
	gso_size_ = tcp->payload;
	ipv6_ = tcp->ip.ipv6;
	count_ = 1;
	next_sequence_ = sequence + static_cast<std::uint32_t>(tcp->payload);
	push_ = push;
	closed_ = push;
	return true;
}

bool TcpCoalescer::empty() const noexcept
{
	return 0 == count_;
}

std::size_t TcpCoalescer::segments() const noexcept
{
	return count_;
}

std::span<const std::uint8_t> TcpCoalescer::finish() noexcept
{
	VnetHeader header;
	std::uint8_t* const packet = buffer_.data() + VNET_HEADER_SIZE;

	if (0 == count_)
	{
		return {};
	}
	if (1 < count_)
	{
		std::uint8_t* const tcp = packet + ip_header_;

		header.flags = VnetHeader::NEEDS_CSUM;
		header.gso_type = ipv6_ ? VnetHeader::GSO_TCPV6 : VnetHeader::GSO_TCPV4;
		header.hdr_len = static_cast<std::uint16_t>(headers_);
		header.gso_size = static_cast<std::uint16_t>(gso_size_);
		header.csum_start = static_cast<std::uint16_t>(ip_header_);
		header.csum_offset = TCP_CHECKSUM;
		if (ipv6_)
		{
			bytes::put(packet + IP6_PAYLOAD_LENGTH, static_cast<std::uint16_t>(size_ - IP6_HEADER));
		}
		else
		{
			bytes::put(packet + IP4_TOTAL_LENGTH, static_cast<std::uint16_t>(size_));
			set_ip4_checksum(packet, ip_header_);
		}
		if (push_)
		{
			tcp[TCP_FLAGS] |= TCP_PSH;
		}
		// NEEDS_CSUM: the field holds the pseudo-header's sum, and the kernel adds the rest.
		store(tcp + TCP_CHECKSUM, fold(pseudo_header(packet, ipv6_, PROTO_TCP, size_ - ip_header_)));
	}
	header.write(std::span(buffer_).first<VNET_HEADER_SIZE>());
	count_ = 0;
	return { buffer_.data(), VNET_HEADER_SIZE + size_ };
}

} // namespace vpn::offload
