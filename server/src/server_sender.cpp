#include "vpn/server/server_sender.hpp"

#include "vpn/bytes.hpp"
#include "vpn/framing.hpp"

#include <algorithm>
#include <cerrno>
#include <memory>
#include <utility>

namespace vpn::server
{

namespace
{

/** A TCP write in progress. libuv calls back even when the session is gone, so it owns its data. */
struct WriteRequest
{
	uv_write_t request{};
	std::vector<std::uint8_t> data;
};

/**
 * @brief Writes TLS output. The session's read side sees a broken connection and ends the session.
 * @return false when the write couldn't start: out of memory, or libuv refused it.
 */
bool write_tcp(uv_tcp_t& tcp, std::vector<std::uint8_t> data) noexcept
{
	try
	{
		auto write = std::make_unique<WriteRequest>();

		write->data = std::move(data);
		write->request.data = write.get();
		const uv_buf_t buffer = uv_buf_init(reinterpret_cast<char*>(write->data.data()),
		                                    static_cast<unsigned>(write->data.size()));
		WriteRequest* const pending = write.release(); // the callback owns it, unless uv_write fails

		if (0 != uv_write(&pending->request, reinterpret_cast<uv_stream_t*>(&tcp), &buffer, 1,
		                  [](uv_write_t* request, int /*status*/) noexcept
		                  { const std::unique_ptr<WriteRequest> owner(
			                    static_cast<WriteRequest*>(request->data)); }))
		{
			write.reset(pending);
			return false;
		}
		return true;
	}
	catch (const std::bad_alloc&)
	{
		return false; // the TLS stream is broken now, and the client will reconnect
	}
}

} // namespace

ServerSender::ServerSender(const SessionTable& sessions, int udp_fd)
    : sessions_(sessions), udp_fd_(udp_fd)
{
	tcp_pending_.reserve(SLOT_COUNT);
}

std::size_t ServerSender::tcp_backlog(const DataSession& session) noexcept
{
	const std::size_t queued =
	    (nullptr == session.tcp)
	        ? 0
	        : uv_stream_get_write_queue_size(reinterpret_cast<const uv_stream_t*>(session.tcp.get()));

	return queued + ((nullptr == session.tls) ? 0 : session.tls->output_size());
}

bool ServerSender::send_packet(DataSession& session, BufferPtr packet) noexcept
{
	if (Transport::udp == session.transport)
	{
		if (Err::ok != session.codec.seal(*packet, PacketKind::tunnel) ||
		    Err::ok != push_session_id(*packet, session.session_id))
		{
			++session.counters.dropped;
			return false;
		}
		queue_datagram(session, std::move(packet));
		++session.counters.tx_packets;
		return true;
	}
	// Dropped here, before SSL_write: bytes that TLS has made can never be dropped.
	if (nullptr == session.tls || proto::TCP_HIGH_WATER < tcp_backlog(session) ||
	    Err::ok != push_frame_header(*packet, proto::FRAME_DATA) ||
	    Err::ok != session.tls->write(packet->data()))
	{
		++session.counters.dropped;
		return false;
	}
	mark_tls_output(session);
	++session.counters.tx_packets;
	return true;
}

Err ServerSender::send_control(DataSession& session, const ctrl::Message& message)
{
	if (nullptr == session.tls)
	{
		return Err::invalid;
	}
	if (Err::ok != ctrl::encode(message, encoded_) || MAX_FRAME_CONTENT < encoded_.size())
	{
		return Err::invalid;
	}
	std::array<std::uint8_t, FRAME_HEADER_SIZE> header{};

	bytes::put(header.data(), static_cast<std::uint16_t>(encoded_.size() + 1));
	header[proto::TCP_PREFIX_SIZE] = proto::FRAME_CONTROL;
	encoded_.insert(encoded_.begin(), header.begin(), header.end());

	const Err err = session.tls->write(encoded_);

	mark_tls_output(session); // a failed write may have made an alert
	return err;
}

Err ServerSender::send_control_udp(DataSession& session, const ctrl::Message& message,
                                   BufferPtr buffer)
{
	if (Err::ok != ctrl::encode(message, encoded_))
	{
		return Err::invalid;
	}
	std::uint8_t* const content = buffer->append(encoded_.size());

	if (nullptr == content)
	{
		return Err::invalid;
	}
	std::ranges::copy(encoded_, content);
	if (const Err err = session.codec.seal(*buffer, PacketKind::control); Err::ok != err)
	{
		return err;
	}
	if (Err::ok != push_session_id(*buffer, session.session_id))
	{
		return Err::invalid;
	}
	queue_datagram(session, std::move(buffer));
	return Err::ok;
}

void ServerSender::mark_tls_output(const DataSession& session)
{
	if (tcp_pending_.end() == std::ranges::find(tcp_pending_, session.session_id))
	{
		tcp_pending_.push_back(session.session_id);
	}
}

void ServerSender::queue_datagram(DataSession& session, BufferPtr buffer) noexcept
{
	if (datagrams_.size() == datagram_count_)
	{
		flush_udp();
	}
	datagrams_[datagram_count_] = { std::move(buffer), session.udp_peer };
	++datagram_count_;
}

void ServerSender::flush() noexcept
{
	flush_udp();
	for (const std::uint32_t id : tcp_pending_)
	{
		DataSession* const session = sessions_[slot_of(id)];

		// The session may have ended since, and another one may have its slot now.
		if (nullptr != session && id == session->session_id)
		{
			flush_tcp(*session);
		}
	}
	tcp_pending_.clear();
}

void ServerSender::flush_tcp(DataSession& session) noexcept
{
	std::vector<std::uint8_t> output;

	if (nullptr == session.tcp || nullptr == session.tls)
	{
		return;
	}
	try
	{
		session.tls->take_output(output);
	}
	catch (const std::bad_alloc&)
	{
		return; // stays in the TLS output for the next flush
	}
	if (!output.empty())
	{
		(void)write_tcp(*session.tcp, std::move(output));
	}
}

void ServerSender::flush_udp() noexcept
{
	std::array<mmsghdr, proto::IO_BATCH> messages{};
	std::array<iovec, proto::IO_BATCH> parts{};

	for (std::size_t i = 0; datagram_count_ > i; ++i)
	{
		Datagram& datagram = datagrams_[i];
		const std::span<std::uint8_t> bytes = datagram.buffer->data();

		parts[i] = { bytes.data(), bytes.size() };
		messages[i].msg_hdr.msg_name = &datagram.peer;
		messages[i].msg_hdr.msg_namelen = sizeof(datagram.peer);
		messages[i].msg_hdr.msg_iov = &parts[i];
		messages[i].msg_hdr.msg_iovlen = 1;
	}
	for (std::size_t sent = 0; datagram_count_ > sent;)
	{
		const int result = ::sendmmsg(udp_fd_, messages.data() + sent,
		                              static_cast<unsigned>(datagram_count_ - sent), 0);

		if (0 > result && EINTR == errno)
		{
			continue;
		}
		if (0 >= result)
		{
			break; // EAGAIN or an error: the rest is dropped, as UDP allows
		}
		sent += static_cast<std::size_t>(result);
	}
	for (std::size_t i = 0; datagram_count_ > i; ++i)
	{
		datagrams_[i].buffer.reset();
	}
	datagram_count_ = 0;
}

} // namespace vpn::server
