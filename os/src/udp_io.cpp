#include "vpn/os/udp_io.hpp"

#include "vpn/protocol.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <utility>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103 // linux/udp.h, Linux 4.18
#endif
#ifndef UDP_GRO
#define UDP_GRO 104 // linux/udp.h, Linux 5.0
#endif

namespace vpn::os
{

namespace
{

/** Room for the largest message GRO hands over: up to 64 KB of datagrams. */
constexpr std::size_t GRO_MESSAGE = 65536;

/** A control buffer for one UDP_SEGMENT or UDP_GRO value, aligned for cmsghdr. */
union Control
{
	cmsghdr align;
	std::array<char, CMSG_SPACE(sizeof(int))> bytes;
};

bool same_peer(const sockaddr_in* a, const sockaddr_in* b) noexcept
{
	if (nullptr == a || nullptr == b)
	{
		return a == b;
	}
	return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
}

/** @return The gso_size the kernel put in a received message, or 0 when it holds one datagram. */
std::size_t gro_size(msghdr& header) noexcept
{
	for (cmsghdr* control = CMSG_FIRSTHDR(&header); nullptr != control;
	     control = CMSG_NXTHDR(&header, control))
	{
		if (SOL_UDP == control->cmsg_level && UDP_GRO == control->cmsg_type)
		{
			int size = 0;

			std::memcpy(&size, CMSG_DATA(control), sizeof(size));
			return (0 < size) ? static_cast<std::size_t>(size) : 0;
		}
	}
	return 0;
}

} // namespace

bool enable_udp_gro(int fd) noexcept
{
	const int on = 1;

	return 0 == ::setsockopt(fd, SOL_UDP, UDP_GRO, &on, sizeof(on));
}

bool udp_gso_supported(int fd) noexcept
{
	int size = 0;
	socklen_t length = sizeof(size);

	return 0 == ::getsockopt(fd, SOL_UDP, UDP_SEGMENT, &size, &length);
}

bool set_udp_buffers(int fd, int bytes) noexcept
{
	const auto set_one = [fd, bytes](int forced, int capped)
	{
		int size = 0;
		socklen_t length = sizeof(size);

		if (0 != ::setsockopt(fd, SOL_SOCKET, forced, &bytes, sizeof(bytes)))
		{
			(void)::setsockopt(fd, SOL_SOCKET, capped, &bytes, sizeof(bytes));
		}
		// The kernel doubles the size it was given, for its own overhead, and reports that.
		return 0 == ::getsockopt(fd, SOL_SOCKET, capped, &size, &length) && bytes <= size;
	};
	const bool send = set_one(SO_SNDBUFFORCE, SO_SNDBUF);
	const bool receive = set_one(SO_RCVBUFFORCE, SO_RCVBUF);

	return send && receive;
}

UdpSender::UdpSender(bool gso) noexcept : gso_(gso)
{
}

bool UdpSender::gso() const noexcept
{
	return gso_;
}

std::size_t UdpSender::send(int fd, std::span<const OutDatagram> datagrams) noexcept
{
	std::size_t done = 0;

	while (datagrams.size() > done)
	{
		const std::span<const OutDatagram> chunk =
		    datagrams.subspan(done, std::min(datagrams.size() - done, proto::IO_BATCH));
		const bool joined = gso_;
		const std::size_t sent = send_some(fd, chunk, joined);

		done += sent;
		if (joined && !gso_)
		{
			continue; // refused: the rest goes again, one datagram at a time
		}
		if (chunk.size() != sent)
		{
			break; // EAGAIN or an error drops the rest
		}
	}
	return datagrams.size() - done;
}

std::size_t UdpSender::send_some(int fd, std::span<const OutDatagram> datagrams, bool gso) noexcept
{
	// Only the entries in use are filled in: zeroing whole arrays costs more than a flush.
	std::array<iovec, proto::IO_BATCH> parts;
	std::array<mmsghdr, proto::IO_BATCH> messages;
	std::array<Control, proto::IO_BATCH> controls;
	std::array<std::size_t, proto::IO_BATCH> segments;
	std::size_t count = 0;

	for (std::size_t i = 0; datagrams.size() > i; ++i)
	{
		parts[i] = { const_cast<std::uint8_t*>(datagrams[i].bytes.data()), datagrams[i].bytes.size() };
	}
	for (std::size_t i = 0; datagrams.size() > i; ++count)
	{
		// A run: one peer, every datagram as big as the first, the last one maybe shorter.
		const std::size_t size = datagrams[i].bytes.size();
		std::size_t end = i + 1;

		for (std::size_t total = size; gso && 0 != size && datagrams.size() > end &&
		                               MAX_SEGMENTS > end - i &&
		                               same_peer(datagrams[i].peer, datagrams[end].peer) &&
		                               size >= datagrams[end].bytes.size() &&
		                               MAX_GSO_BYTES >= total + datagrams[end].bytes.size();)
		{
			const bool shorter = size > datagrams[end].bytes.size();

			total += datagrams[end].bytes.size();
			++end;
			if (shorter)
			{
				break; // a shorter datagram ends the run
			}
		}
		msghdr& header = messages[count].msg_hdr;

		messages[count] = {};
		header.msg_name = const_cast<sockaddr_in*>(datagrams[i].peer);
		header.msg_namelen = (nullptr == datagrams[i].peer) ? 0 : sizeof(sockaddr_in);
		header.msg_iov = &parts[i];
		header.msg_iovlen = end - i;
		if (1 < end - i)
		{
			const auto gso_size = static_cast<std::uint16_t>(size);

			controls[count] = {};
			header.msg_control = controls[count].bytes.data();
			header.msg_controllen = CMSG_SPACE(sizeof(gso_size));
			cmsghdr* const control = CMSG_FIRSTHDR(&header);
			control->cmsg_level = SOL_UDP;
			control->cmsg_type = UDP_SEGMENT;
			control->cmsg_len = CMSG_LEN(sizeof(gso_size));
			std::memcpy(CMSG_DATA(control), &gso_size, sizeof(gso_size));
		}
		segments[count] = end - i;
		i = end;
	}

	std::size_t done = 0; // messages
	std::size_t sent = 0; // datagrams
	while (count > done)
	{
		const int result =
		    ::sendmmsg(fd, messages.data() + done, static_cast<unsigned>(count - done), 0);

		if (0 > result && EINTR == errno)
		{
			continue;
		}
		if (0 > result)
		{
			// EIO: the route's device can't segment; EINVAL: a run doesn't fit the path MTU.
			if (1 < segments[done] && (EIO == errno || EINVAL == errno || EOPNOTSUPP == errno ||
			                           ENOPROTOOPT == errno))
			{
				gso_ = false;
			}
			break;
		}
		for (std::size_t k = 0; static_cast<std::size_t>(result) > k; ++k)
		{
			sent += segments[done + k];
		}
		done += static_cast<std::size_t>(result);
	}
	return sent;
}

UdpReceiver::UdpReceiver(BufferPool& pool, bool gro, Sink sink)
    : pool_(pool), sink_(std::move(sink))
{
	if (gro)
	{
		// Not zeroed: pages are touched only when data lands in them.
		big_ = std::make_unique_for_overwrite<std::uint8_t[]>(proto::IO_BATCH * GRO_MESSAGE);
	}
}

std::size_t UdpReceiver::read_burst(int fd)
{
	return (nullptr == big_) ? read_plain(fd) : read_gro(fd);
}

std::uint64_t UdpReceiver::dropped() const noexcept
{
	return dropped_;
}

std::size_t UdpReceiver::read_plain(int fd)
{
	std::array<BufferPtr, proto::IO_BATCH> buffers;
	std::array<sockaddr_in, proto::IO_BATCH> sources;
	std::array<iovec, proto::IO_BATCH> parts;
	std::array<mmsghdr, proto::IO_BATCH> messages;
	std::size_t count = 0;

	for (; buffers.size() > count; ++count)
	{
		buffers[count] = pool_.acquire();
		if (nullptr == buffers[count])
		{
			break;
		}
		const std::span<std::uint8_t> room = buffers[count]->tailroom();

		parts[count] = { room.data(), room.size() };
		sources[count] = {};
		messages[count] = {};
		messages[count].msg_hdr.msg_name = &sources[count];
		messages[count].msg_hdr.msg_namelen = sizeof(sources[count]);
		messages[count].msg_hdr.msg_iov = &parts[count];
		messages[count].msg_hdr.msg_iovlen = 1;
	}
	if (0 == count)
	{
		return 0; // every buffer is in use: read again on the next wakeup
	}
	// ECONNREFUSED after an ICMP error is ignored: liveness notices a dead channel.
	const int received =
	    ::recvmmsg(fd, messages.data(), static_cast<unsigned>(count), MSG_DONTWAIT, nullptr);
	std::size_t delivered = 0;

	for (int i = 0; received > i; ++i)
	{
		const auto at = static_cast<std::size_t>(i);

		if (0 != (messages[at].msg_hdr.msg_flags & MSG_TRUNC))
		{
			++dropped_;
			continue;
		}
		(void)buffers[at]->append(messages[at].msg_len);
		++delivered;
		if (!sink_(std::move(buffers[at]), sources[at]))
		{
			break;
		}
	}
	return delivered;
}

std::size_t UdpReceiver::read_gro(int fd)
{
	std::array<sockaddr_in, proto::IO_BATCH> sources;
	std::array<iovec, proto::IO_BATCH> parts;
	std::array<mmsghdr, proto::IO_BATCH> messages;
	std::array<Control, proto::IO_BATCH> controls;

	for (std::size_t i = 0; proto::IO_BATCH > i; ++i)
	{
		parts[i] = { big_.get() + i * GRO_MESSAGE, GRO_MESSAGE };
		sources[i] = {};
		messages[i] = {};
		messages[i].msg_hdr.msg_name = &sources[i];
		messages[i].msg_hdr.msg_namelen = sizeof(sources[i]);
		messages[i].msg_hdr.msg_iov = &parts[i];
		messages[i].msg_hdr.msg_iovlen = 1;
		messages[i].msg_hdr.msg_control = controls[i].bytes.data();
		messages[i].msg_hdr.msg_controllen = controls[i].bytes.size();
	}
	const int received = ::recvmmsg(fd, messages.data(), static_cast<unsigned>(messages.size()),
	                                MSG_DONTWAIT, nullptr);
	std::size_t delivered = 0;

	for (int i = 0; received > i; ++i)
	{
		const auto at = static_cast<std::size_t>(i);
		msghdr& header = messages[at].msg_hdr;

		if (0 != (header.msg_flags & MSG_TRUNC))
		{
			++dropped_;
			continue;
		}
		const std::size_t length = messages[at].msg_len;
		const std::size_t size = (0 == gro_size(header)) ? length : gro_size(header);

		// The kernel joined datagrams of one flow: each but the last is exactly `size` bytes.
		for (std::size_t offset = 0; length > offset; offset += size)
		{
			const std::size_t piece = std::min(size, length - offset);
			BufferPtr buffer = pool_.acquire();

			if (nullptr == buffer || buffer->tailroom().size() < piece)
			{
				dropped_ += (length - offset + size - 1) / size; // this one and the rest
				break;
			}
			std::memcpy(buffer->tailroom().data(), big_.get() + at * GRO_MESSAGE + offset, piece);
			(void)buffer->append(piece);
			++delivered;
			if (!sink_(std::move(buffer), sources[at]))
			{
				return delivered;
			}
		}
	}
	return delivered;
}

} // namespace vpn::os
