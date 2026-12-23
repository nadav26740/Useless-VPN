#include "vpn/server/client_receiver.hpp"

#include "vpn/framing.hpp"
#include "vpn/protocol.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <new>
#include <sys/socket.h>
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
                          UdpControlHandler on_control, FatalHandler on_fatal, bool tun_offload,
                          bool udp_gro)
{
	try
	{
		writer_ = std::make_unique<os::TunWriter>(tun_offload);
		udp_reader_ = std::make_unique<os::UdpReceiver>(
		    pool_, udp_gro,
		    [this, delivered = std::size_t{ 0 }](BufferPtr datagram, const sockaddr_in& source) mutable
		    {
			    on_datagram(std::move(datagram), source, uv_now(poll_->loop));
			    // With GRO a read can be hundreds of datagrams: send on what they made every
			    // IO_BATCH, as a read without GRO would, so no TCP backlog fills up meanwhile.
			    if (nullptr != poll_ && 0 == ++delivered % proto::IO_BATCH)
			    {
				    flush_tun();
				    router_.flush();
			    }
			    return nullptr != poll_;
		    });
	}
	catch (const std::bad_alloc&)
	{
		return Err::no_memory;
	}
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
		if (!allow_client_to_client_)
		{
			++session.counters.dropped;
			return;
		}
		(void)router_.route(std::move(packet)); // counts what it drops
		return;
	}
	write_tun(bytes);
}

void ClientReceiver::write_tun(std::span<const std::uint8_t> packet) noexcept
{
	// A full vpns0 queue drops the packet, as a full link would.
	if (nullptr != writer_ && nullptr != poll_ && Err::io == writer_->write(tun_fd_, packet))
	{
		stop();
		on_fatal_("vpns0 write error");
	}
}

void ClientReceiver::flush_tun() noexcept
{
	if (nullptr != writer_ && nullptr != poll_ && Err::io == writer_->flush(tun_fd_))
	{
		stop();
		on_fatal_("vpns0 write error");
	}
}

bool ClientReceiver::coalescing() const noexcept
{
	return nullptr != writer_ && writer_->coalescing();
}

/** @brief Reads up to IO_BATCH datagrams with one recvmmsg and handles them. */
void ClientReceiver::read_burst() noexcept
{
	(void)udp_reader_->read_burst(udp_fd_);
	if (nullptr == poll_)
	{
		return; // stopped after a fatal error
	}
	flush_tun();
	router_.flush();
}

std::uint64_t ClientReceiver::dropped() const noexcept
{
	return dropped_ + ((nullptr == udp_reader_) ? 0 : udp_reader_->dropped()) + tun_dropped();
}

std::uint64_t ClientReceiver::tun_dropped() const noexcept
{
	return (nullptr == writer_) ? 0 : writer_->dropped();
}

} // namespace vpn::server
