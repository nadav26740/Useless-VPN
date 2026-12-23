#include "vpn/client/sender.hpp"

#include "vpn/bytes.hpp"
#include "vpn/framing.hpp"
#include "vpn/protocol.hpp"

#include <algorithm>
#include <new>
#include <span>
#include <utility>

namespace vpn::client
{

Sender::Sender(TcpTransport& tcp, UdpTransport& udp, TlsSession& tls, PacketCodec& codec,
               BufferPool& pool)
    : tcp_(tcp), udp_(udp), tls_(tls), codec_(codec), pool_(pool)
{
	record_.reserve(TlsSession::MAX_RECORD);
}

void Sender::set_session_id(std::uint32_t session_id) noexcept
{
	session_id_ = session_id;
}

void Sender::set_transport(DataTransport transport) noexcept
{
	transport_ = transport;
}

Err Sender::send_control(const ctrl::Message& message)
{
	if (Err::ok != ctrl::encode(message, encoded_) || MAX_FRAME_CONTENT < encoded_.size())
	{
		return Err::invalid;
	}
	std::array<std::uint8_t, FRAME_HEADER_SIZE> header{};

	bytes::put(header.data(), static_cast<std::uint16_t>(encoded_.size() + 1));
	header[proto::TCP_PREFIX_SIZE] = proto::FRAME_CONTROL;
	encoded_.insert(encoded_.begin(), header.begin(), header.end());
	if (Err::ok != write_record() || Err::ok != tls_.write(encoded_))
	{
		return Err::closed;
	}
	return flush();
}

Err Sender::send_udp_control(const ctrl::Message& message)
{
	BufferPtr buffer = pool_.acquire();

	if (nullptr == buffer)
	{
		return Err::again;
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
	if (const Err err = codec_.seal(*buffer, PacketKind::control); Err::ok != err)
	{
		return err;
	}
	if (Err::ok != push_session_id(*buffer, session_id_))
	{
		return Err::invalid;
	}
	udp_.queue(std::move(buffer));
	udp_.flush();
	return Err::ok;
}

Err Sender::send_packet(BufferPtr packet) noexcept
{
	const std::size_t size = packet->data().size();

	if (DataTransport::udp == transport_)
	{
		const Err err = codec_.seal(*packet, PacketKind::tunnel);

		if (Err::closed == err)
		{
			return Err::closed; // the counter limit: reconnect
		}
		if (Err::ok != err || Err::ok != push_session_id(*packet, session_id_))
		{
			++dropped_;
			return Err::again;
		}
		udp_.queue(std::move(packet), size);
		++sent_;
		sent_bytes_ += size;
		return Err::ok;
	}
	// Dropped here, before TLS: bytes that TLS has made can never be dropped.
	if (proto::TCP_HIGH_WATER < tcp_.queued() + tls_.output_size() + record_.size() ||
	    Err::ok != push_frame_header(*packet, proto::FRAME_DATA))
	{
		++dropped_;
		return Err::again;
	}
	const std::span<const std::uint8_t> frame = packet->data();

	static_assert(FRAME_HEADER_SIZE + MAX_FRAME_CONTENT <= TlsSession::MAX_RECORD);
	if (TlsSession::MAX_RECORD < record_.size() + frame.size() && Err::ok != write_record())
	{
		return Err::closed;
	}
	// Fits in the capacity reserved by the constructor, so it never allocates.
	record_.insert(record_.end(), frame.begin(), frame.end());
	++sent_;
	sent_bytes_ += size;
	return Err::ok;
}

Err Sender::write_record() noexcept
{
	if (record_.empty())
	{
		return Err::ok;
	}
	const Err err = tls_.write(record_);

	record_.clear();
	return (Err::ok == err) ? Err::ok : Err::closed;
}

Err Sender::flush() noexcept
{
	std::vector<std::uint8_t> output;

	udp_.flush();
	if (Err::ok != write_record())
	{
		return Err::closed;
	}
	try
	{
		tls_.take_output(output);
	}
	catch (const std::bad_alloc&)
	{
		return Err::ok; // stays in the TLS output for the next flush
	}
	return output.empty() ? Err::ok : tcp_.write(std::move(output));
}

std::uint64_t Sender::dropped() const noexcept
{
	return dropped_;
}

std::uint64_t Sender::sent() const noexcept
{
	return sent_ - udp_.unsent();
}

std::uint64_t Sender::sent_bytes() const noexcept
{
	return sent_bytes_ - udp_.unsent_bytes();
}

} // namespace vpn::client
