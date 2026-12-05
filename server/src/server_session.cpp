#include "vpn/server/server_session.hpp"

#include "vpn/server/address_pool.hpp"

#include <algorithm>
#include <utility>

namespace vpn::server
{

namespace
{

/** A connection that sends what's queued, then closes. It owns itself until then. */
struct Closer
{
	uv_shutdown_t request{};
	loop::HandlePtr<uv_tcp_t> tcp;
	loop::HandlePtr<uv_timer_t> timer;
};

/**
 * @brief Closes a connection after its queued writes, or after ServerSession::LINGER_MS when the peer doesn't
 *        read. Closing at once would cancel the writes, and with them the final CLOSE.
 */
void close_gracefully(uv_loop_t* loop, loop::HandlePtr<uv_tcp_t> tcp) noexcept
{
	if (nullptr == tcp)
	{
		return;
	}
	(void)uv_read_stop(reinterpret_cast<uv_stream_t*>(tcp.get()));
	try
	{
		auto closer = std::make_unique<Closer>();

		closer->tcp = std::move(tcp);
		closer->timer =
		    loop::make_handle<uv_timer_t>([loop](uv_timer_t* timer) { return uv_timer_init(loop, timer); });
		if (nullptr == closer->timer)
		{
			return; // closes at once
		}
		closer->timer->data = closer.get();
		if (0 != uv_shutdown(&closer->request, reinterpret_cast<uv_stream_t*>(closer->tcp.get()),
		                     [](uv_shutdown_t* request, int /*status*/) noexcept
		                     { const std::unique_ptr<Closer> owner(static_cast<Closer*>(request->data)); }))
		{
			return; // closes at once
		}
		// From here the shutdown callback owns the closer. When the timer closes the connection,
		// libuv cancels the shutdown, and its callback still runs.
		(void)uv_timer_start(closer->timer.get(),
		                     [](uv_timer_t* timer) noexcept { static_cast<Closer*>(timer->data)->tcp.reset(); },
		                     ServerSession::LINGER_MS, 0);
		Closer* const raw = closer.get();

		raw->request.data = closer.release(); // the callback runs later and takes it back
	}
	catch (const std::bad_alloc&)
	{
		return; // whatever was made closes at once
	}
}

} // namespace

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
	if (State::open == state_)
	{
		read_frames();
	}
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

/** @brief Checks the client's key, claims a slot and sends TUN_CONFIG, all in one callback. */
void ServerSession::login() noexcept
{
	const std::optional<crypto::PublicKey>& peer_key = data_.tls->peer_key();

	if (!peer_key.has_value())
	{
		end(Ending::error, ctrl::Code::auth_failed); // TLS requires a certificate: can't happen
		return;
	}
	const crypto::PublicKey& key = *peer_key;
	const auto client = context_.authorized.find(key);
	crypto::SecretKey secret;
	Claim claim;

	if (context_.authorized.end() == client)
	{
		end(Ending::error, ctrl::Code::auth_failed);
		return;
	}
	key_ = key;
	try
	{
		name_ = client->second;
	}
	catch (const std::bad_alloc&)
	{
		end(Ending::error, ctrl::Code::internal);
		return;
	}
	if (Err::ok != data_.tls->take_udp_secret(secret) || Err::ok != data_.keys.install_initial(secret))
	{
		end(Ending::error, ctrl::Code::internal);
		return;
	}
	if (const Err err = context_.registry.claim(key, context_.worker, now(), claim); Err::ok != err)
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
		const TunConfig config{ data_.tun_ip,       TunConfig::PREFIX_LEN,  data_.session_id,
		                        context_.network.mtu, data_.tun_ip6, context_.network.dns };

		if (Err::ok != context_.sender.send_control(data_, { 0, config }))
		{
			end(Ending::quiet, ctrl::Code::internal);
			return;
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

void ServerSession::read_frames() noexcept
{
	while (State::open == state_)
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

		while (State::open == state_ && Err::ok == (framed = framer_.next(input, frame)))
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
		context_.receiver.on_tcp_data(data_, frame.content);
		return;
	}
	ctrl::Message message;

	try
	{
		if (Err::ok != ctrl::decode(frame.content, message))
		{
			end(Ending::error, ctrl::Code::protocol_error);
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

void ServerSession::end(Ending how, ctrl::Code code) noexcept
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
				(void)context_.sender.send_control(data_, { 0, ctrl::Error{ code, {} } });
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
			context_.events.down(name_, code);
		}
		catch (...)
		{
			context_.logger.warn("session {}: its end could not be reported", name_);
		}
	}
	close_gracefully(context_.loop.get(), std::move(data_.tcp));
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
