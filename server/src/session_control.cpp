#include "vpn/server/session_control.hpp"

#include "vpn/crypto.hpp"

#include <type_traits>
#include <variant>

namespace vpn::server
{

SessionControl::SessionControl(ServerSender& sender, BufferPool& pool, bool udp_available)
    : sender_(sender), pool_(pool), udp_available_(udp_available)
{
}

ControlResult SessionControl::reply(DataSession& session, const ctrl::Message& message)
{
	return (Err::ok == sender_.send_control(session, message)) ? ControlResult::keep
	                                                           : ControlResult::failed;
}

ControlResult SessionControl::on_tcp(DataSession& session, const ctrl::Message& message)
{
	const std::uint32_t id = message.request_id;

	if (!ctrl::is_allowed(ctrl::type_of(message.body), ctrl::Channel::tcp))
	{
		return ControlResult::protocol_error;
	}
	return std::visit(
	    [&](const auto& body) -> ControlResult
	    {
		    using Body = std::decay_t<decltype(body)>;

		    if constexpr (std::is_same_v<Body, ctrl::Heartbeat>)
		    {
			    if (drop_heartbeats_ > session.ignored_heartbeats)
			    {
				    ++session.ignored_heartbeats; // test mode: no PONG
				    return ControlResult::keep;
			    }
			    return reply(session, { id, ctrl::Pong{} });
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::Rekey>)
		    {
			    return rekey(session, id, body);
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::UdpRegister>)
		    {
			    if (!udp_available_)
			    {
				    return reply(session, { id, ctrl::Error{ ctrl::Code::udp_unavailable, {} } });
			    }
			    session.udp_allowed = true;
			    return reply(session, { id, ctrl::UdpRegisterAck{} });
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::FallbackNotice>)
		    {
			    session.transport = Transport::tcp;
			    return ControlResult::keep;
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::Close>)
		    {
			    return ControlResult::close;
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::Error>)
		    {
			    // request_id 0 is fatal to the session. Otherwise it refuses one request, and the
			    // server makes none.
			    return (0 == id) ? ControlResult::close : ControlResult::keep;
		    }
		    else if constexpr (std::is_same_v<Body, ctrl::Unsupported>)
		    {
			    if (0 != body.field)
			    {
				    return ControlResult::protocol_error; // a second HELLO, or a WELCOME
			    }
			    // From a newer client: refuse a request, ignore anything else.
			    return (0 == id)
			               ? ControlResult::keep
			               : reply(session, { id, ctrl::Error{ ctrl::Code::unsupported, {} } });
		    }
		    else
		    {
			    return ControlResult::protocol_error; // a second HELLO, or only the server sends it
		    }
	    },
	    message.body);
}

/**
 * @brief Answers REKEY (SRD/docs/02-protocol.md §7). The new keys are installed at once, but the
 *        session keeps sending with the old ones until a packet arrives under the new ones.
 */
ControlResult SessionControl::rekey(DataSession& session, std::uint32_t request_id,
                                    const ctrl::Rekey& rekey)
{
	const ctrl::Message refused{ request_id, ctrl::Error{ ctrl::Code::rekey_failed, {} } };
	crypto::SecretKey secret;
	crypto::SecretKey shared;
	crypto::PublicKey pub{};

	// One rekey at a time: the previous one waits for its first packet.
	if (session.keys.rekey_unconfirmed() ||
	    Err::ok != crypto::x25519_keypair(secret, pub) ||
	    Err::ok != crypto::x25519_shared(secret, rekey.eph_pub, shared) ||
	    Err::ok != session.keys.rekey(shared, rekey.new_key_id))
	{
		return reply(session, refused);
	}
	return reply(session, { request_id, ctrl::RekeyAck{ rekey.new_key_id, pub } });
}

void SessionControl::on_udp(DataSession& session, const ctrl::Message& message)
{
	const auto* const probe = std::get_if<ctrl::UdpProbe>(&message.body);
	BufferPtr buffer = pool_.acquire();

	if (nullptr == probe || nullptr == buffer)
	{
		return;
	}
	if (Err::ok != sender_.send_control_udp(session, { message.request_id, ctrl::UdpProbePong{ probe->nonce } },
	                                        std::move(buffer)))
	{
		++dropped_pongs_;
	}
}

void SessionControl::set_drop_heartbeats(std::uint32_t count) noexcept
{
	drop_heartbeats_ = count;
}

std::uint64_t SessionControl::dropped_pongs() const noexcept
{
	return dropped_pongs_;
}

} // namespace vpn::server
