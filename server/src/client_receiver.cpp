#include "vpn/server/client_receiver.hpp"

#include "vpn/framing.hpp"
#include "vpn/protocol.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <new>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace vpn::server
{

namespace
{

constexpr std::size_t IPV4_HEADER = 20;
constexpr std::size_t IPV4_SOURCE = 12;
constexpr std::size_t IPV6_HEADER = 40;
constexpr std::size_t IPV6_SOURCE = 8;

} // namespace

bool source_is_own(std::span<const std::uint8_t> packet, const DataSession& session) noexcept
{
	const unsigned version = packet.empty() ? 0U : (packet[0] >> 4U);

	if (4 == version && IPV4_HEADER <= packet.size())
	{
		return std::ranges::equal(packet.subspan(IPV4_SOURCE, 4), session.tun_ip);
	}
	if (6 == version && IPV6_HEADER <= packet.size() && session.tun_ip6)
	{
		return std::ranges::equal(packet.subspan(IPV6_SOURCE, 16), session.tun_ip6->ip);
	}
	return false;
}

ClientReceiver::ClientReceiver(SessionTable& sessions, BufferPool& pool, TunRouter& router,
                               bool allow_client_to_client)
    : sessions_(sessions), pool_(pool), router_(router),
      allow_client_to_client_(allow_client_to_client)
{
}

Err ClientReceiver::start(loop::EventLoop& loop, int udp_fd, int tun_fd,
                          UdpControlHandler on_control, FatalHandler on_fatal, bool tun_offload)
{
	try
	{
		coalescer_ = tun_offload ? std::make_unique<offload::TcpCoalescer>() : nullptr;
	}
	catch (const std::bad_alloc&)
	{
		return Err::no_memory;
	}
	coalesce_ = true;
	poll_ = loop::make_handle<uv_poll_t>([&](uv_poll_t* poll)
	                                     { return uv_poll_init(loop.get(), poll, udp_fd); });
	if (nullptr == poll_)
	{
		return Err::io;
	}
	udp_fd_ = udp_fd;
	tun_fd_ = tun_fd;
	on_control_ = std::move(on_control);
	on_fatal_ = std::move(on_fatal);
	poll_->data = this;
	if (0 != uv_poll_start(poll_.get(), UV_READABLE,
	                       [](uv_poll_t* poll, int status, int /*events*/) noexcept
	                       {
		                       if (0 == status)
		                       {
			                       static_cast<ClientReceiver*>(poll->data)->read_burst();
		                       }
	                       }))
	{
		poll_.reset();
		return Err::io;
	}
	return Err::ok;
}

void ClientReceiver::stop() noexcept
{
	poll_.reset();
}

void ClientReceiver::on_tcp_data(DataSession& session, std::span<const std::uint8_t> packet) noexcept
{
	BufferPtr buffer = pool_.acquire();

	session.transport = Transport::tcp;
	if (nullptr == buffer || buffer->tailroom().size() < packet.size())
	{
		++session.counters.dropped;
		return;
	}
	std::ranges::copy(packet, buffer->append(packet.size()));
	forward(session, std::move(buffer));
	router_.flush();
}

void ClientReceiver::on_datagram(BufferPtr datagram, const sockaddr_in& source,
                                 std::uint64_t now_ms) noexcept
{
	std::uint32_t session_id = 0;
	PacketKind kind = PacketKind::control;

	if (Err::ok != pull_session_id(*datagram, session_id))
	{
		++dropped_;
		return;
	}
	DataSession* const session = sessions_[slot_of(session_id)];

	// Before UDP_REGISTER the session takes nothing over UDP, not even UDP_PROBE.
	if (nullptr == session || session_id != session->session_id || !session->udp_allowed ||
	    Err::ok != session->codec.open(*datagram, now_ms, kind))
	{
		++dropped_;
		return;
	}
	session->last_valid_ms = now_ms;
	session->udp_peer = source; // the client may have moved
	if (PacketKind::tunnel == kind)
	{
		session->transport = Transport::udp;
		forward(*session, std::move(datagram));
		return;
	}
	ctrl::Message message;

	if (Err::ok != ctrl::decode(datagram->data(), message) ||
	    !ctrl::is_allowed(ctrl::type_of(message.body), ctrl::Channel::udp))
	{
		++dropped_;
		return;
	}
	if (on_control_)
	{
		on_control_(*session, message);
	}
}

std::uint64_t ClientReceiver::dropped() const noexcept
{
	return dropped_;
}

/** @brief Sends an authentic packet on: to vpns0, or to another client. */
void ClientReceiver::forward(DataSession& session, BufferPtr packet) noexcept
{
	const std::span<const std::uint8_t> bytes = packet->data();

	if (!source_is_own(bytes, session))
	{
		++session.counters.dropped; // spoofed, or not an IP packet
		return;
	}
	++session.counters.rx_packets;
	if (destination_slot(bytes, router_.network()))
	{
		if (!allow_client_to_client_ || !router_.route(std::move(packet)))
		{
			++session.counters.dropped;
		}
		return;
	}
	write_tun(bytes);
}

void ClientReceiver::write_tun(std::span<const std::uint8_t> packet) noexcept
{
	if (nullptr == coalescer_)
	{
		std::array<iovec, 1> part{ { { const_cast<std::uint8_t*>(packet.data()), packet.size() } } };

		(void)write_parts(part, false);
		return;
	}
	if (coalesce_ && coalescer_->add(packet))
	{
		return;
	}
	if (!coalescer_->empty())
	{
		flush_tun();
		if (coalesce_ && coalescer_->add(packet))
		{
			return;
		}
	}
	write_alone(packet, false);
}

void ClientReceiver::write_alone(std::span<const std::uint8_t> packet, bool refusable) noexcept
{
	static constexpr std::array<std::uint8_t, offload::VNET_HEADER_SIZE> NO_OFFLOAD{};
	std::array<iovec, 2> parts{ { { const_cast<std::uint8_t*>(NO_OFFLOAD.data()), NO_OFFLOAD.size() },
		                          { const_cast<std::uint8_t*>(packet.data()), packet.size() } } };

	(void)write_parts(parts, refusable);
}

void ClientReceiver::flush_tun() noexcept
{
	if (nullptr == coalescer_ || coalescer_->empty())
	{
		return;
	}
	const std::size_t segments = coalescer_->segments();
	const std::span<const std::uint8_t> joined = coalescer_->finish();
	std::array<iovec, 1> part{ { { const_cast<std::uint8_t*>(joined.data()), joined.size() } } };

	if (EINVAL != write_parts(part, 1 < segments))
	{
		return;
	}
	// The kernel refused the joined packet. Its segments are still good, so they go one by one,
	// and this worker stops joining: a refusal says something about this kernel, not this packet.
	coalesce_ = false;
	offload::GsoSplitter splitter;
	std::array<std::uint8_t, proto::MAX_MTU> segment{};

	if (Err::ok != splitter.start(offload::VnetHeader::read(joined.first<offload::VNET_HEADER_SIZE>()),
	                              joined.subspan(offload::VNET_HEADER_SIZE)))
	{
		return;
	}
	for (std::size_t size = 0; nullptr != poll_ && 0 != (size = splitter.next(segment));)
	{
		write_alone(std::span(segment).first(size), true); // a refused one is dropped
	}
}

bool ClientReceiver::coalescing() const noexcept
{
	return nullptr != coalescer_ && coalesce_;
}

int ClientReceiver::write_parts(std::span<iovec> parts, bool refusable) noexcept
{
	while (true)
	{
		const ssize_t written = ::writev(tun_fd_, parts.data(), static_cast<int>(parts.size()));

		if (0 <= written || EAGAIN == errno)
		{
			return 0; // a full vpns0 queue drops the packet, as a full link would
		}
		if (EINTR == errno)
		{
			continue;
		}
		if (refusable && EINVAL == errno)
		{
			return EINVAL;
		}
		stop();
		on_fatal_("vpns0 write error");
		return errno;
	}
}

/** @brief Reads up to IO_BATCH datagrams with one recvmmsg and handles them. */
void ClientReceiver::read_burst() noexcept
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
		return; // every buffer is in use: read again on the next wakeup
	}
	const int received =
	    ::recvmmsg(udp_fd_, messages.data(), static_cast<unsigned>(count), MSG_DONTWAIT, nullptr);
	const std::uint64_t now_ms = uv_now(poll_->loop);

	for (int i = 0; received > i; ++i)
	{
		const mmsghdr& message = messages[static_cast<std::size_t>(i)];
		BufferPtr& buffer = buffers[static_cast<std::size_t>(i)];

		if (0 != (message.msg_hdr.msg_flags & MSG_TRUNC))
		{
			++dropped_;
			continue;
		}
		(void)buffer->append(message.msg_len);
		on_datagram(std::move(buffer), sources[static_cast<std::size_t>(i)], now_ms);
		if (nullptr == poll_)
		{
			return; // stopped after a fatal error
		}
	}
	flush_tun();
	router_.flush();
}

} // namespace vpn::server
