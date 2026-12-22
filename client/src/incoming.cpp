#include "vpn/client/incoming.hpp"

#include <new>

namespace vpn::client
{

IncomingModule::IncomingModule(TlsSession& tls, PacketCodec& codec, IIncomingSink& sink)
    : tls_(tls), codec_(codec), sink_(sink)
{
}

void IncomingModule::set_version(proto::Version version) noexcept
{
	version_ = version;
}

void IncomingModule::set_session_id(std::uint32_t session_id) noexcept
{
	session_id_ = session_id;
}

void IncomingModule::stop() noexcept
{
	stopped_ = true;
}

void IncomingModule::read_frames() noexcept
{
	try
	{
		while (!stopped_)
		{
			std::size_t got = 0;
			const Err err = tls_.read(plain_, got);

			if (Err::again == err)
			{
				return;
			}
			if (Err::ok != err)
			{
				sink_.on_tls_end((TlsState::closed == tls_.state()) ? "the server ended TLS"
				                                                     : tls_.error_text());
				return;
			}
			std::span<std::uint8_t> input(plain_.data(), got);
			Frame frame;
			Err framed = Err::ok;

			while (!stopped_ && Err::ok == (framed = framer_.next(input, frame)))
			{
				on_frame(frame);
			}
			if (!stopped_ && Err::protocol == framed)
			{
				sink_.on_protocol_error("a bad frame");
				return;
			}
		}
	}
	catch (...)
	{
		sink_.on_tls_end("an internal error");
	}
}

void IncomingModule::on_frame(const Frame& frame)
{
	if (proto::FRAME_DATA == frame.type)
	{
		sink_.on_valid(ctrl::Channel::tcp);
		if (!stopped_)
		{
			sink_.on_packet(frame.content);
		}
		return;
	}
	ctrl::Message message;

	if (Err::ok != ctrl::decode(frame.content, message, version_))
	{
		sink_.on_protocol_error("a bad control message");
		return;
	}
	if (!ctrl::is_allowed(ctrl::type_of(message.body), ctrl::Channel::tcp))
	{
		sink_.on_protocol_error("a UDP-only message over TCP");
		return;
	}
	sink_.on_valid(ctrl::Channel::tcp);
	if (!stopped_)
	{
		sink_.on_control(message, ctrl::Channel::tcp);
	}
}

bool IncomingModule::on_datagram(PacketBuffer& datagram, std::uint64_t now_ms) noexcept
{
	std::uint32_t session_id = 0;
	PacketKind kind = PacketKind::tunnel;

	if (stopped_ || Err::ok != pull_session_id(datagram, session_id) || session_id_ != session_id ||
	    Err::ok != codec_.open(datagram, now_ms, kind))
	{
		++dropped_;
		return false;
	}
	try
	{
		if (PacketKind::tunnel == kind)
		{
			sink_.on_valid(ctrl::Channel::udp);
			if (!stopped_)
			{
				sink_.on_packet(datagram.data());
			}
			return true;
		}
		ctrl::Message message;

		// Over UDP the server sends only UDP_PROBE_PONG. Anything else is dropped.
		if (Err::ok != ctrl::decode(datagram.data(), message) ||
		    ctrl::Type::udp_probe_pong != ctrl::type_of(message.body))
		{
			++dropped_;
			return false;
		}
		sink_.on_valid(ctrl::Channel::udp);
		if (!stopped_)
		{
			sink_.on_control(message, ctrl::Channel::udp);
		}
		return true;
	}
	catch (...)
	{
		++dropped_;
		return false;
	}
}

std::uint64_t IncomingModule::dropped() const noexcept
{
	return dropped_;
}

} // namespace vpn::client
