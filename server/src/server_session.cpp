#include "vpn/server/server_session.hpp"

#include "vpn/loop/stream.hpp"
#include "vpn/server/address_pool.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <format>
#include <utility>

namespace vpn::server
{

ServerSession::ServerSession(SessionSet& set, SessionRegistry::HandshakeTicket ticket,
                             loop::HandlePtr<uv_tcp_t> tcp, std::uint64_t now_ms)
    : set_(set), context_(set.context()), ticket_(std::move(ticket)), started_ms_(now_ms)
{
	data_.tcp = std::move(tcp);
}

ServerSession::~ServerSession()
{
	end(Ending::quiet, ctrl::Code::shutdown);
}

Err ServerSession::start()
{
	data_.tls = TlsSession::create(context_.tls);
	if (nullptr == data_.tls)
	{
		end(Ending::quiet, ctrl::Code::internal);
		return Err::crypto;
	}
	data_.tcp->data = this;
	const int started = uv_read_start(
	    reinterpret_cast<uv_stream_t*>(data_.tcp.get()),
	    [](uv_handle_t* handle, std::size_t /*suggested*/, uv_buf_t* buffer) noexcept
	    {
		    auto* const session = static_cast<ServerSession*>(handle->data);

		    *buffer = uv_buf_init(session->received_.data(),
		                          static_cast<unsigned>(session->received_.size()));
	    },
	    [](uv_stream_t* stream, ssize_t size, const uv_buf_t* /*buffer*/) noexcept
	    { static_cast<ServerSession*>(stream->data)->on_read(size); });

	if (0 != started)
	{
		end(Ending::quiet, ctrl::Code::internal);
		return Err::io;
	}
	return Err::ok;
}

std::uint64_t ServerSession::now() const noexcept
{
	return uv_now(context_.loop.get());
}

void ServerSession::on_read(ssize_t size) noexcept
{
	if (0 > size)
	{
		end(Ending::quiet, ctrl::Code::normal); // EOF or a broken connection
		return;
	}
	if (0 == size || State::ended == state_)
	{
		return;
	}
	const auto* const bytes = reinterpret_cast<const std::uint8_t*>(received_.data());

	if (Err::ok != data_.tls->feed({ bytes, static_cast<std::size_t>(size) }))
	{
		end(Ending::quiet, ctrl::Code::internal);
		return;
	}
	if (State::handshake == state_)
	{
		continue_handshake();
	}
	if (takes_frames()) // HELLO can come with the end of the handshake
	{
		read_frames();
	}
	context_.receiver.flush_tun(); // with offloads, the data frames of this read in few writes
	context_.sender.flush();
}

void ServerSession::continue_handshake() noexcept
{
	const Err err = data_.tls->handshake();

	context_.sender.write_now(data_); // not in the table yet: flush() can't see it
	if (Err::again == err)
	{
		return;
	}
	if (Err::ok != err)
	{
		end(Ending::quiet, ctrl::Code::normal); // e.g. no certificate, or the wrong ALPN
		return;
	}
	login();
}

/** @brief Version 2: logs in, all in this callback. Version 3: waits for HELLO if authorized. */
void ServerSession::login() noexcept
{
	peer_.protocol = data_.tls->version().value_or(proto::Version::v2);
	peer_.key_exchange = data_.tls->key_exchange().value_or(KeyExchange::x25519);
	if (!authorize())
	{
		return;
	}
	if (proto::Version::v3 == peer_.protocol)
	{
		state_ = State::hello_wait; // it keeps its handshake ticket and timeout
		return;
	}
	open_session(std::nullopt);
}

/** @brief Checks the client's key. @return Whether it may log in. If not, the session has ended. */
bool ServerSession::authorize() noexcept
{
	const std::optional<crypto::PublicKey>& peer_key = data_.tls->peer_key();

	if (!peer_key.has_value())
	{
		end(Ending::error, ctrl::Code::auth_failed); // TLS requires a certificate: can't happen
		return false;
	}
	const crypto::PublicKey& key = *peer_key;
	const auto client = context_.authorized.find(key);

	if (context_.authorized.end() == client)
	{
		end(Ending::error, ctrl::Code::auth_failed);
		return false;
	}
	key_ = key;
	try
	{
		name_ = client->second;
	}
	catch (const std::bad_alloc&)
	{
		end(Ending::error, ctrl::Code::internal);
		return false;
	}
	return true;
}

/** @brief The first message of a version 3 session: HELLO, or the client gives up. */
void ServerSession::on_first_message(const ctrl::Message& message)
{
	const auto* const hello = std::get_if<Hello>(&message.body);
	const auto* const unsupported = std::get_if<ctrl::Unsupported>(&message.body);

	if (nullptr != hello && 0 == message.request_id)
	{
		on_hello(*hello);
		return;
	}
	if (nullptr != unsupported && ctrl::Type::hello == unsupported->type)
	{
		end(Ending::error, ctrl::Code::unsupported,
		    std::format("field {:#06x}", unsupported->field));
		return;
	}
	if (std::holds_alternative<ctrl::Error>(message.body) ||
	    std::holds_alternative<ctrl::Close>(message.body))
	{
		end(Ending::quiet, ctrl::Code::normal);
		return;
	}
	end(Ending::error, ctrl::Code::protocol_error);
}

/** @brief Makes the server's choices and logs in (SRD/docs/02-protocol.md §4.6). */
void ServerSession::on_hello(const Hello& hello)
{
	Welcome welcome;

	if (Err::ok != choose(hello, welcome))
	{
		end(Ending::error, ctrl::Code::unsupported, "no common cipher or rekey method");
		return;
	}
	if (Err::ok != add_reserved(welcome))
	{
		end(Ending::error, ctrl::Code::internal);
		return;
	}
	welcome.software_version = software_version();
	peer_.software_version = hello.software_version;
	open_session(std::move(welcome));
}

/**
 * @brief Claims a slot and sends the tunnel settings. The key stays authorized until here:
 *        set_authorized() ends a session whose key is revoked while it waits for HELLO.
 * @param welcome Version 3: the server's choices. Version 2: nullopt, so TUN_CONFIG goes out.
 */
void ServerSession::open_session(std::optional<Welcome> welcome) noexcept
{
	crypto::SecretKey secret;
	Claim claim;

	if (!key_ || Err::ok != data_.tls->take_udp_secret(secret) ||
	    Err::ok != data_.keys.install_initial(secret))
	{
		end(Ending::error, ctrl::Code::internal);
		return;
	}
	if (const Err err = context_.registry.claim(*key_, context_.worker, now(), claim);
	    Err::ok != err)
	{
		end(Ending::error, (Err::busy == err) ? ctrl::Code::no_address : ctrl::Code::internal);
		return;
	}
	ticket_.reset(); // the handshake is over
	place_ = claim.place;
	if (claim.replaced)
	{
		// The new session takes the slot at once. The old one ends without touching it.
		if (context_.worker == claim.replaced->worker)
		{
			(void)set_.end_at(*claim.replaced, Ending::close, ctrl::Code::normal);
		}
		else if (context_.events.replaced_elsewhere)
		{
			context_.events.replaced_elsewhere(*claim.replaced);
		}
	}
	data_.session_id = claim.session_id;
	data_.tun_ip = client_ip(context_.network.subnet, claim.place.slot);
	if (context_.network.subnet6)
	{
		data_.tun_ip6 = client_ip6(*context_.network.subnet6, claim.place.slot);
	}
	data_.last_valid_ms = now();
	state_ = State::open;
	context_.table[claim.place.slot] = &data_;

	try
	{
		TunConfig config{ data_.tun_ip,       TunConfig::PREFIX_LEN,  data_.session_id,
		                        context_.network.mtu, data_.tun_ip6, context_.network.dns };

		ctrl::Message reply;

		if (welcome)
		{
			welcome->tunnel = std::move(config);
			reply.body = std::move(*welcome);
		}
		else
		{
			reply.body = std::move(config);
		}
		if (Err::ok != context_.sender.send_control(data_, reply))
		{
			end(Ending::quiet, ctrl::Code::internal);
			return;
		}
		since_ = std::chrono::system_clock::now();
		context_.logger.debug("session {}: protocol {}, client version {}, key exchange {}", name_,
		                      static_cast<unsigned>(peer_.protocol),
		                      peer_.software_version.empty() ? "unknown" : peer_.software_version,
		                      to_string(peer_.key_exchange));
		if (0 != context_.blackhole_ms)
		{
			data_.muted_until_ms = now() + context_.blackhole_ms; // test mode
		}
		if (context_.events.up)
		{
			context_.events.up(name_, data_.tun_ip);
		}
	}
	catch (const std::bad_alloc&)
	{
		end(Ending::error, ctrl::Code::internal);
	}
}

bool ServerSession::takes_frames() const noexcept
{
	return State::open == state_ || State::hello_wait == state_;
}

void ServerSession::read_frames() noexcept
{
	while (takes_frames())
	{
		std::size_t got = 0;
		const Err err = data_.tls->read(plain_, got);

		if (Err::again == err)
		{
			return;
		}
		if (Err::ok != err)
		{
			end(Ending::quiet, ctrl::Code::normal); // close_notify, or a TLS error
			return;
		}
		std::span<std::uint8_t> input(plain_.data(), got);
		Frame frame;
		Err framed = Err::ok;

		while (takes_frames() && Err::ok == (framed = framer_.next(input, frame)))
		{
			on_frame(frame);
		}
		if (Err::protocol == framed)
		{
			end(Ending::error, ctrl::Code::protocol_error);
			return;
		}
	}
}

void ServerSession::on_frame(const Frame& frame) noexcept
{
	data_.last_valid_ms = now(); // anything valid keeps the session alive
	if (proto::FRAME_DATA == frame.type)
	{
		if (State::hello_wait == state_)
		{
			end(Ending::error, ctrl::Code::protocol_error);
			return;
		}
		context_.receiver.on_tcp_data(data_, frame.content);
		return;
	}
	ctrl::Message message;

	try
	{
		if (Err::ok != ctrl::decode(frame.content, message, peer_.protocol))
		{
			end(Ending::error, ctrl::Code::protocol_error);
			return;
		}
		context_.logger.debug("ctrl rx {} session={}", ctrl::to_string(ctrl::type_of(message.body)),
		                      data_.session_id);
		if (State::hello_wait == state_)
		{
			on_first_message(message);
			return;
		}
		switch (context_.control.on_tcp(data_, message))
		{
		case ControlResult::keep:
			return;
		case ControlResult::close:
			end(Ending::quiet, ctrl::Code::normal);
			return;
		case ControlResult::protocol_error:
			end(Ending::error, ctrl::Code::protocol_error);
			return;
		case ControlResult::failed:
			end(Ending::quiet, ctrl::Code::internal);
			return;
		}
	}
	catch (const std::bad_alloc&)
	{
		end(Ending::error, ctrl::Code::internal);
	}
}

void ServerSession::end(Ending how, ctrl::Code code, std::string_view text) noexcept
{
	if (State::ended == state_)
	{
		return;
	}
	const bool was_open = State::open == state_;

	state_ = State::ended;
	if (nullptr != data_.tls && TlsState::open == data_.tls->state())
	{
		try
		{
			if (Ending::error == how)
			{
				(void)context_.sender.send_control(
				    data_, { 0, ctrl::Error{ code, std::string(text) } });
			}
			if (Ending::quiet != how)
			{
				(void)context_.sender.send_control(data_, { 0, ctrl::Close{ code } });
			}
		}
		catch (const std::bad_alloc&)
		{
			// the client sees the connection close instead
			context_.logger.warn("session {}: out of memory for its last message", name_);
		}
		data_.tls->shutdown();
	}
	if (nullptr != data_.tls)
	{
		context_.sender.write_now(data_);
	}
	if (place_)
	{
		// A session that was replaced doesn't own the slot any more: leave the new one alone.
		if (&data_ == context_.table[place_->slot])
		{
			context_.table[place_->slot] = nullptr;
		}
		context_.registry.release(place_->slot, place_->generation, now());
	}
	ticket_.reset();
	if (was_open && context_.events.down)
	{
		try
		{
			context_.events.down(name_, code, data_.counters);
		}
		catch (...)
		{
			context_.logger.warn("session {}: its end could not be reported", name_);
		}
	}
	loop::close_after_writes(context_.loop.get(), std::move(data_.tcp), LINGER_MS);
	set_.reap_later();
}

ServerSession::State ServerSession::state() const noexcept
{
	return state_;
}

DataSession& ServerSession::data() noexcept
{
	return data_;
}

const std::optional<SessionPlace>& ServerSession::place() const noexcept
{
	return place_;
}

const std::optional<crypto::PublicKey>& ServerSession::key() const noexcept
{
	return key_;
}

const std::string& ServerSession::name() const noexcept
{
	return name_;
}

std::chrono::system_clock::time_point ServerSession::since() const noexcept
{
	return since_;
}

const PeerInfo& ServerSession::peer() const noexcept
{
	return peer_;
}

std::uint64_t ServerSession::started_ms() const noexcept
{
	return started_ms_;
}

SessionSet::SessionSet(WorkerContext& context) : context_(context)
{
	reaper_ = loop::make_handle<uv_check_t>([&context](uv_check_t* check)
	                                        { return uv_check_init(context.loop.get(), check); });
	if (nullptr != reaper_)
	{
		reaper_->data = this;
	}
}

SessionSet::~SessionSet()
{
	sessions_.clear(); // each one ends quietly in its destructor
}

WorkerContext& SessionSet::context() noexcept
{
	return context_;
}

Err SessionSet::add(std::unique_ptr<ServerSession> session)
{
	ServerSession& added = *session;

	sessions_.push_back(std::move(session));
	return added.start();
}

void SessionSet::for_each(const std::function<void(ServerSession&)>& visit)
{
	for (const std::unique_ptr<ServerSession>& session : sessions_)
	{
		if (ServerSession::State::ended != session->state())
		{
			visit(*session);
		}
	}
}

bool SessionSet::end_at(const SessionPlace& place, Ending how, ctrl::Code code)
{
	for (const std::unique_ptr<ServerSession>& session : sessions_)
	{
		if (ServerSession::State::ended != session->state() && session->place() == place)
		{
			session->end(how, code);
			return true;
		}
	}
	return false;
}

void SessionSet::set_authorized(AuthorizedKeys keys)
{
	context_.authorized = std::move(keys);
	for_each(
	    [this](ServerSession& session)
	    {
		    if (session.key() && !context_.authorized.contains(*session.key()))
		    {
			    session.end(Ending::error, ctrl::Code::revoked);
		    }
	    });
	context_.sender.flush();
}

void SessionSet::end_all(ctrl::Code code)
{
	for_each([code](ServerSession& session) { session.end(Ending::close, code); });
}

std::size_t SessionSet::size() const noexcept
{
	return static_cast<std::size_t>(
	    std::ranges::count_if(sessions_, [](const std::unique_ptr<ServerSession>& session)
	                          { return ServerSession::State::ended != session->state(); }));
}

void SessionSet::reap_later() noexcept
{
	if (nullptr == reaper_ || 0 != uv_is_active(reinterpret_cast<uv_handle_t*>(reaper_.get())))
	{
		return;
	}
	(void)uv_check_start(reaper_.get(),
	                     [](uv_check_t* check) noexcept
	                     {
		                     (void)uv_check_stop(check);
		                     static_cast<SessionSet*>(check->data)->reap();
	                     });
}

void SessionSet::reap() noexcept
{
	std::erase_if(sessions_, [](const std::unique_ptr<ServerSession>& session)
	              { return ServerSession::State::ended == session->state(); });
}

} // namespace vpn::server
