#include "vpn/client/control_module.hpp"

#include <array>
#include <cstring>
#include <format>
#include <string>
#include <type_traits>
#include <variant>

namespace vpn::client
{

namespace
{

/** @return A random probe nonce, or 0 when the random source fails (still a valid nonce). */
std::uint64_t random_nonce() noexcept
{
	std::array<std::uint8_t, sizeof(std::uint64_t)> bytes{};
	std::uint64_t nonce = 0;

	if (Err::ok == crypto::random_bytes(bytes))
	{
		std::memcpy(&nonce, bytes.data(), bytes.size());
	}
	return nonce;
}

} // namespace

const char* to_string(DataTransport transport) noexcept
{
	return (DataTransport::udp == transport) ? "udp" : "tcp";
}

ControlModule::ControlModule(SessionKeys& keys, IControlOutput& out, const NetTimings& timings,
                             std::uint32_t rekey_interval_s, std::uint64_t now_ms)
    : keys_(keys), out_(out), timings_(timings),
      rekey_interval_ms_(std::uint64_t{ rekey_interval_s } * 1000), last_tcp_ms_(now_ms),
      last_heartbeat_ms_(now_ms), last_rekey_ms_(now_ms)
{
}

std::uint32_t ControlModule::next_request_id() noexcept
{
	if (0 == ++request_id_) // never 0
	{
		request_id_ = 1;
	}
	return request_id_;
}

void ControlModule::lose(std::string_view reason)
{
	if (lost_)
	{
		return;
	}
	lost_ = true;
	rekey_secret_.clear();
	out_.lost(reason);
}

bool ControlModule::send_tcp(const ctrl::Message& message)
{
	if (lost_)
	{
		return false;
	}
	if (Err::ok != out_.send_tcp(message))
	{
		lose("the TCP connection broke");
		return false;
	}
	return true;
}

void ControlModule::send_probe(std::uint64_t now_ms)
{
	probe_nonce_ = random_nonce();
	last_probe_ms_ = now_ms;
	// A probe that can't be sent counts as a missing pong.
	(void)out_.send_udp({ next_request_id(), ctrl::UdpProbe{ probe_nonce_ } });
}

void ControlModule::on_valid(ctrl::Channel channel, std::uint64_t now_ms) noexcept
{
	if (ctrl::Channel::udp == channel)
	{
		last_udp_ms_ = now_ms;
		return;
	}
	last_tcp_ms_ = now_ms;
}

void ControlModule::on_message(const ctrl::Message& message, std::uint64_t now_ms)
{
	if (lost_)
	{
		return;
	}
	const std::uint32_t id = message.request_id;

	std::visit(
	    [&](const auto& body)
	    {
		    using Body = std::decay_t<decltype(body)>;

		    if constexpr (std::is_same_v<Body, ctrl::Pong>)
		    {
			    return; // on_valid() did the work
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::UdpRegisterAck>)
		    {
			    if (Switch::registering == switch_ && id == switch_request_)
			    {
				    switch_ = Switch::probing;
				    probe_sent_ms_ = now_ms;
				    send_probe(now_ms);
			    }
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::UdpProbePong>)
		    {
			    if (Switch::probing == switch_ && probe_nonce_ == body.nonce)
			    {
				    switch_ = Switch::none;
				    transport_ = DataTransport::udp;
				    last_udp_ms_ = now_ms;
				    out_.use_transport(DataTransport::udp, "udp_enabled");
				    out_.switch_done(true, true, {});
			    }
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::RekeyAck>)
		    {
			    on_rekey_ack(id, body, now_ms);
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::Error>)
		    {
			    if (0 == id)
			    {
				    lose(std::format("the server ended the session: {}", ctrl::to_string(body.code)));
				    return;
			    }
			    on_error(id, body, now_ms);
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::Close>)
		    {
			    lose(std::format("the server closed the session: {}", ctrl::to_string(body.reason)));
		    }
		    else
		    {
			    if constexpr (std::is_same_v<Body, ctrl::Unsupported>)
			    {
				    if (0 == body.field)
				    {
					    return; // an unknown message, from a newer server
				    }
			    }
			    // TUN_CONFIG or WELCOME again, or a message only the client sends
			    (void)send_tcp({ 0, ctrl::Error{ ctrl::Code::protocol_error, {} } });
			    (void)send_tcp({ 0, ctrl::Close{ ctrl::Code::protocol_error } });
			    lose(std::format("protocol error: unexpected {}",
			                     ctrl::to_string(ctrl::type_of(message.body))));
		    }
	    },
	    message.body);
}

Err ControlModule::set_udp(bool on, std::uint64_t now_ms)
{
	if (Switch::none != switch_ || Rekey::idle != rekey_)
	{
		return Err::busy;
	}
	if (on == (DataTransport::udp == transport_))
	{
		out_.switch_done(on, true, {});
		return Err::ok;
	}
	if (!on)
	{
		transport_ = DataTransport::tcp;
		out_.use_transport(DataTransport::tcp, "udp_disabled");
		if (send_tcp({ next_request_id(), ctrl::FallbackNotice{ 0 } }))
		{
			out_.switch_done(false, true, {});
		}
		return Err::ok;
	}
	switch_request_ = next_request_id();
	switch_started_ms_ = now_ms;
	switch_ = Switch::registering;
	(void)send_tcp({ switch_request_, ctrl::UdpRegister{} });
	return Err::ok;
}

void ControlModule::fail_switch(ctrl::Code code, std::string_view reason)
{
	switch_ = Switch::none;
	// Data stayed on TCP during the switch.
	if (send_tcp({ next_request_id(), ctrl::FallbackNotice{ static_cast<std::uint16_t>(code) } }))
	{
		out_.switch_done(true, false, reason);
	}
}

void ControlModule::fall_back(ctrl::Code code)
{
	transport_ = DataTransport::tcp;
	out_.use_transport(DataTransport::tcp, std::format("fallback {}", ctrl::to_string(code)));
	(void)send_tcp({ next_request_id(), ctrl::FallbackNotice{ static_cast<std::uint16_t>(code) } });
}

void ControlModule::set_rekey_interval(std::uint32_t seconds) noexcept
{
	rekey_interval_ms_ = std::uint64_t{ seconds } * 1000;
}

void ControlModule::start_rekey(std::uint64_t now_ms)
{
	crypto::PublicKey pub{};

	last_rekey_ms_ = now_ms;
	if (Err::ok != out_.update_tls_keys())
	{
		lose("the TLS keys could not be renewed");
		return;
	}
	// UDP keys only while UDP is in use, and never before the last new keys were confirmed.
	if (DataTransport::udp != transport_ || keys_.rekey_unconfirmed() ||
	    Err::ok != crypto::x25519_keypair(rekey_secret_, pub))
	{
		return;
	}
	rekey_key_id_ = static_cast<std::uint8_t>(keys_.key_id() + 1);
	rekey_request_ = next_request_id();
	rekey_started_ms_ = now_ms;
	rekey_ = Rekey::waiting_ack;
	(void)send_tcp({ rekey_request_, ctrl::Rekey{ rekey_key_id_, pub } });
}

void ControlModule::on_rekey_ack(std::uint32_t request_id, const ctrl::RekeyAck& ack,
                                 std::uint64_t now_ms)
{
	crypto::SecretKey shared;

	if (Rekey::waiting_ack != rekey_ || request_id != rekey_request_ ||
	    rekey_key_id_ != ack.new_key_id)
	{
		lose("protocol error: unexpected REKEY_ACK");
		return;
	}
	if (Err::ok != crypto::x25519_shared(rekey_secret_, ack.eph_pub, shared) ||
	    Err::ok != keys_.rekey(shared, ack.new_key_id))
	{
		lose("the new UDP keys could not be made");
		return;
	}
	rekey_secret_.clear();
	rekey_ = Rekey::confirming;
	send_probe(now_ms); // the server switches to the new keys when this arrives
}

void ControlModule::on_error(std::uint32_t request_id, const ctrl::Error& error, std::uint64_t now_ms)
{
	if (Switch::none != switch_ && request_id == switch_request_)
	{
		fail_switch(error.code, (ctrl::Code::udp_unavailable == error.code)
		                            ? "the server doesn't offer UDP"
		                            : "the server refused UDP");
		return;
	}
	if (Rekey::waiting_ack == rekey_ && request_id == rekey_request_)
	{
		rekey_ = Rekey::idle; // REKEY_FAILED: try again later
		rekey_secret_.clear();
		rekey_retry_ms_ = now_ms + timings_.quiet_ms;
	}
}

void ControlModule::tick(std::uint64_t now_ms)
{
	if (lost_)
	{
		return;
	}
	keys_.expire(now_ms);
	check_liveness(now_ms);
	if (!lost_)
	{
		check_switch(now_ms);
	}
	if (!lost_)
	{
		check_rekey(now_ms);
	}
}

void ControlModule::check_liveness(std::uint64_t now_ms)
{
	if (timings_.dead_ms <= now_ms - last_tcp_ms_)
	{
		lose("nothing came from the server over TCP");
		return;
	}
	if (timings_.quiet_ms <= now_ms - last_tcp_ms_ &&
	    timings_.quiet_ms <= now_ms - last_heartbeat_ms_)
	{
		last_heartbeat_ms_ = now_ms;
		if (!send_tcp({ next_request_id(), ctrl::Heartbeat{} }))
		{
			return;
		}
	}
	if (DataTransport::udp != transport_ || Switch::none != switch_)
	{
		return;
	}
	if (timings_.dead_ms <= now_ms - last_udp_ms_)
	{
		fall_back(ctrl::Code::timeout);
		return;
	}
	if (timings_.quiet_ms <= now_ms - last_udp_ms_ && timings_.quiet_ms <= now_ms - last_probe_ms_)
	{
		send_probe(now_ms);
	}
}

void ControlModule::check_switch(std::uint64_t now_ms)
{
	if (Switch::none == switch_)
	{
		return;
	}
	if (timings_.switch_timeout_ms <= now_ms - switch_started_ms_)
	{
		fail_switch(ctrl::Code::timeout, "the server didn't answer the UDP switch");
		return;
	}
	if (Switch::probing == switch_ && timings_.probe_timeout_ms <= now_ms - probe_sent_ms_)
	{
		fail_switch(ctrl::Code::timeout, "no UDP_PROBE_PONG: UDP seems blocked");
	}
}

void ControlModule::check_rekey(std::uint64_t now_ms)
{
	switch (rekey_)
	{
	case Rekey::waiting_ack:
		if (timings_.rekey_timeout_ms <= now_ms - rekey_started_ms_)
		{
			lose("no REKEY_ACK from the server");
		}
		return;
	case Rekey::confirming:
		if (!keys_.rekey_unconfirmed() || DataTransport::udp != transport_)
		{
			rekey_ = Rekey::idle;
		}
		else if (timings_.rekey_probe_ms <= now_ms - last_probe_ms_)
		{
			send_probe(now_ms);
		}
		return;
	case Rekey::idle:
		break;
	}
	const bool interval = rekey_interval_ms_ <= now_ms - last_rekey_ms_;
	const bool counters = DataTransport::udp == transport_ && keys_.needs_rekey();

	if ((interval || counters) && rekey_retry_ms_ <= now_ms && Switch::none == switch_)
	{
		start_rekey(now_ms);
	}
}

DataTransport ControlModule::transport() const noexcept
{
	return transport_;
}

bool ControlModule::switching() const noexcept
{
	return Switch::none != switch_;
}

bool ControlModule::rekeying() const noexcept
{
	return Rekey::idle != rekey_;
}

} // namespace vpn::client
