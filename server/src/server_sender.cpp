#include "vpn/server/server_sender.hpp"

#include "vpn/bytes.hpp"
#include "vpn/framing.hpp"
#include "vpn/loop/stream.hpp"

#include <algorithm>
#include <cerrno>
#include <memory>
#include <span>
#include <utility>

namespace vpn::server
{

namespace
{

constexpr std::uint64_t NS_PER_MS = 1'000'000;

} // namespace

ServerSender::ServerSender(const SessionTable& sessions, int udp_fd)
    : sessions_(sessions), udp_fd_(udp_fd)
{
	tcp_pending_.reserve(SLOT_COUNT);
	record_.reserve(TlsSession::MAX_RECORD);
}

std::size_t ServerSender::tcp_backlog(const DataSession& session) noexcept
{
	const std::size_t queued =
	    (nullptr == session.tcp)
	        ? 0
	        : uv_stream_get_write_queue_size(reinterpret_cast<const uv_stream_t*>(session.tcp.get()));

	return queued + ((nullptr == session.tls) ? 0 : session.tls->output_size());
}

void ServerSender::set_logger(Logger* logger) noexcept
{
	logger_ = logger;
}

bool ServerSender::send_packet(DataSession& session, BufferPtr packet) noexcept
{
	if (0 != session.muted_until_ms) // test mode --blackhole
	{
		++session.counters.dropped;
		return false;
	}
	if (nullptr != pacer_)
	{
		if (Transport::udp == session.transport)
		{
			if (!pacer_->push(session.session_id, std::move(packet), uv_hrtime()))
			{
				++session.counters.dropped;
				return false;
			}
			return true;
		}
		// The client has moved to TCP: what still waits goes first.
		pacer_->drain(session.session_id, [this](std::uint32_t id, BufferPtr waiting) noexcept
		              { send_paced(id, std::move(waiting)); });
	}
	return send_now(session, std::move(packet));
}

bool ServerSender::send_now(DataSession& session, BufferPtr packet) noexcept
{
	if (Transport::udp == session.transport)
	{
		if (Err::ok != session.codec.seal(*packet, PacketKind::tunnel) ||
		    Err::ok != push_session_id(*packet, session.session_id))
		{
			++session.counters.dropped;
			return false;
		}
		queue_datagram(session, std::move(packet), PacketKind::tunnel);
		++session.counters.tx_packets;
		return true;
	}
	// Dropped here, before SSL_write: bytes that TLS has made can never be dropped.
	if (nullptr == session.tls ||
	    proto::TCP_HIGH_WATER < tcp_backlog(session) + record_size(session) ||
	    Err::ok != push_frame_header(*packet, proto::FRAME_DATA))
	{
		++session.counters.dropped;
		return false;
	}
	const std::span<const std::uint8_t> frame = packet->data();

	static_assert(FRAME_HEADER_SIZE + MAX_FRAME_CONTENT <= TlsSession::MAX_RECORD);
	if ((record_owner_ != session.session_id ||
	     TlsSession::MAX_RECORD < record_.size() + frame.size()) &&
	    Err::ok != write_record())
	{
		++session.counters.dropped;
		return false;
	}
	// Fits in the capacity reserved by the constructor, so it never allocates.
	record_owner_ = session.session_id;
	record_.insert(record_.end(), frame.begin(), frame.end());
	mark_tls_output(session);
	++session.counters.tx_packets;
	return true;
}

std::size_t ServerSender::record_size(const DataSession& session) const noexcept
{
	return (record_owner_ == session.session_id) ? record_.size() : 0;
}

Err ServerSender::write_record() noexcept
{
	if (record_.empty())
	{
		return Err::ok;
	}
	DataSession* const owner = sessions_[slot_of(record_owner_)];
	// The owner may have ended since, and then its frames have nowhere to go.
	const Err err = (nullptr == owner || record_owner_ != owner->session_id || nullptr == owner->tls)
	                    ? Err::ok
	                    : owner->tls->write(record_);

	record_.clear();
	return err;
}

Err ServerSender::send_control(DataSession& session, const ctrl::Message& message)
{
	if (0 != session.muted_until_ms) // test mode --blackhole
	{
		return Err::ok;
	}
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
	if (0 != record_size(session))
	{
		if (const Err err = write_record(); Err::ok != err)
		{
			mark_tls_output(session); // a failed write may have made an alert
			return err;
		}
	}

	if (nullptr != logger_)
	{
		logger_->debug("ctrl tx {} session={}", ctrl::to_string(ctrl::type_of(message.body)),
		               session.session_id);
	}
	const Err err = session.tls->write(encoded_);

	mark_tls_output(session); // a failed write may have made an alert
	return err;
}

Err ServerSender::send_control_udp(DataSession& session, const ctrl::Message& message,
                                   BufferPtr buffer)
{
	if (0 != session.muted_until_ms) // test mode --blackhole
	{
		return Err::ok;
	}
	if (nullptr != logger_)
	{
		logger_->debug("ctrl tx {} session={}", ctrl::to_string(ctrl::type_of(message.body)),
		               session.session_id);
	}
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
	queue_datagram(session, std::move(buffer), PacketKind::control);
	return Err::ok;
}

void ServerSender::mark_tls_output(const DataSession& session)
{
	if (tcp_pending_.end() == std::ranges::find(tcp_pending_, session.session_id))
	{
		tcp_pending_.push_back(session.session_id);
	}
}

void ServerSender::queue_datagram(DataSession& session, BufferPtr buffer, PacketKind kind) noexcept
{
	if (datagrams_.size() == datagram_count_)
	{
		flush_udp();
	}
	datagrams_[datagram_count_] = { std::move(buffer), session.udp_peer,
		                                (PacketKind::tunnel == kind) ? session.session_id : 0 };
	++datagram_count_;
}

void ServerSender::pace_udp(loop::EventLoop& loop, std::uint32_t rate_mbit)
{
	auto pacer = std::make_unique<UdpPacer>(rate_mbit);

	pacing_ = std::make_unique<loop::Timer>(loop,
	                                        [this]
	                                        {
		                                        pacing_armed_ = false;
		                                        flush();
	                                        });
	pacing_armed_ = false;
	pacer_ = std::move(pacer);
}

void ServerSender::stop_pacing() noexcept
{
	pacing_.reset();
	pacer_.reset();
}

std::uint64_t ServerSender::pacing_dropped() const noexcept
{
	return (nullptr == pacer_) ? 0 : pacer_->dropped();
}

void ServerSender::send_paced(std::uint32_t session_id, BufferPtr packet) noexcept
{
	DataSession* const session = sessions_[slot_of(session_id)];

	// The session may have ended since, and another one may have its slot now.
	if (nullptr != session && session_id == session->session_id)
	{
		(void)send_now(*session, std::move(packet)); // the counters say when it was dropped
	}
}

void ServerSender::release_paced() noexcept
{
	if (nullptr == pacer_ || 0 == pacer_->queued())
	{
		return;
	}
	pacer_->release(uv_hrtime(), [this](std::uint32_t id, BufferPtr packet) noexcept
	                { send_paced(id, std::move(packet)); });
	if (0 != pacer_->queued() && !pacing_armed_)
	{
		// libuv counts whole milliseconds. The pacer makes up for a timer that comes late.
		pacing_->start((pacer_->wait_ns() + NS_PER_MS - 1) / NS_PER_MS);
		pacing_armed_ = true;
	}
}

void ServerSender::flush() noexcept
{
	release_paced();
	if (0 != datagram_count_)
	{
		flush_udp();
	}
	(void)write_record(); // a refused record ends its session, which TLS reports on its next read
	for (const std::uint32_t id : tcp_pending_)
	{
		DataSession* const session = sessions_[slot_of(id)];

		// The session may have ended since, and another one may have its slot now.
		if (nullptr != session && id == session->session_id)
		{
			write_now(*session);
		}
	}
	tcp_pending_.clear();
}

void ServerSender::write_now(DataSession& session) noexcept
{
	std::vector<std::uint8_t> output;

	if (nullptr == session.tcp || nullptr == session.tls)
	{
		return;
	}
	if (0 != record_size(session))
	{
		(void)write_record();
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
		(void)loop::write_owned(*reinterpret_cast<uv_stream_t*>(session.tcp.get()), std::move(output));
	}
}

void ServerSender::set_udp_gso(bool on) noexcept
{
	udp_sender_ = os::UdpSender(on);
}

bool ServerSender::udp_gso() const noexcept
{
	return udp_sender_.gso();
}

void ServerSender::flush_udp() noexcept
{
	// Only the entries in use are filled in: zeroing the array cost more than the rest of a flush.
	std::array<os::OutDatagram, proto::IO_BATCH> out;

	for (std::size_t i = 0; datagram_count_ > i; ++i)
	{
		out[i] = { datagrams_[i].buffer->data(), &datagrams_[i].peer };
	}
	// A full socket buffer or an error drops the rest, as UDP allows.
	const std::size_t sent =
	    datagram_count_ - udp_sender_.send(udp_fd_, std::span(out).first(datagram_count_));

	for (std::size_t i = 0; datagram_count_ > i; ++i)
	{
		if (sent <= i)
		{
			count_refused(datagrams_[i]);
		}
		datagrams_[i].buffer.reset();
	}
	datagram_count_ = 0;
}

void ServerSender::count_refused(const Datagram& datagram) noexcept
{
	DataSession* const session = sessions_[slot_of(datagram.counted_for)];

	++refused_;
	// The session may have ended since, and another one may have its slot now.
	if (0 != datagram.counted_for && nullptr != session &&
	    datagram.counted_for == session->session_id)
	{
		--session->counters.tx_packets;
		++session->counters.dropped;
	}
}

std::uint64_t ServerSender::refused() const noexcept
{
	return refused_;
}

} // namespace vpn::server
