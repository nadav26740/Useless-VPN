#include "vpn/server/sweeper.hpp"

#include "vpn/protocol.hpp"

namespace vpn::server
{

Sweeper::Sweeper(loop::EventLoop& loop, SessionSet& sessions)
    : sessions_(sessions),
      timer_(loop, [this, &loop] { sweep(uv_now(loop.get())); })
{
}

void Sweeper::start() noexcept
{
	timer_.start(INTERVAL_MS, INTERVAL_MS);
}

void Sweeper::stop() noexcept
{
	timer_.stop();
}

void Sweeper::sweep(std::uint64_t now_ms)
{
	sessions_.for_each(
	    [now_ms](ServerSession& session)
	    {
		    if (ServerSession::State::handshake == session.state() ||
		        ServerSession::State::hello_wait == session.state())
		    {
			    if (proto::HANDSHAKE_TIMEOUT_MS <= now_ms - session.started_ms())
			    {
				    session.end(Ending::close, ctrl::Code::timeout); // silent before TLS is up
			    }
			    return;
		    }
		    DataSession& data = session.data();

		    if (proto::SERVER_IDLE_MS <= now_ms - data.last_valid_ms)
		    {
			    session.end(Ending::close, ctrl::Code::timeout);
			    return;
		    }
		    data.keys.expire(now_ms);
		    if (0 != data.muted_until_ms && data.muted_until_ms <= now_ms)
		    {
			    data.muted_until_ms = 0; // test mode --blackhole is over
		    }
	    });
	sessions_.context().sender.flush();
}

} // namespace vpn::server
