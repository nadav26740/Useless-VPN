#include "vpn/server/acceptor.hpp"

#include "vpn/protocol.hpp"
#include "vpn/unique_fd.hpp"

#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>

namespace vpn::server
{

Acceptor::Acceptor(SessionSet& sessions)
    : sessions_(sessions),
      pause_(sessions.context().loop,
             [this]
             {
	             paused_ = false;
	             watch();
             })
{
}

Err Acceptor::start(int listen_fd)
{
	if (nullptr != poll_)
	{
		return Err::invalid;
	}
	uv_loop_t* const loop = sessions_.context().loop.get();

	poll_ = loop::make_handle<uv_poll_t>([loop, listen_fd](uv_poll_t* poll)
	                                     { return uv_poll_init(loop, poll, listen_fd); });
	if (nullptr == poll_)
	{
		return Err::io;
	}
	poll_->data = this;
	listen_fd_ = listen_fd;
	stopped_ = false;
	watch();
	return (0 != uv_is_active(reinterpret_cast<uv_handle_t*>(poll_.get()))) ? Err::ok : Err::io;
}

void Acceptor::watch() noexcept
{
	if (stopped_ || paused_ || nullptr == poll_)
	{
		return;
	}
	(void)uv_poll_start(poll_.get(), UV_READABLE,
	                    [](uv_poll_t* poll, int /*status*/, int /*events*/) noexcept
	                    { static_cast<Acceptor*>(poll->data)->on_readable(); });
}

void Acceptor::stop() noexcept
{
	stopped_ = true;
	pause_.stop();
	if (nullptr != poll_)
	{
		(void)uv_poll_stop(poll_.get());
	}
}

void Acceptor::on_readable() noexcept
{
	for (std::size_t i = 0; proto::IO_BATCH > i && !stopped_ && !paused_; ++i)
	{
		sockaddr_in peer{};
		socklen_t size = sizeof(peer);
		const int fd = ::accept4(listen_fd_, reinterpret_cast<sockaddr*>(&peer), &size,
		                         SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (0 <= fd)
		{
			take(fd, peer);
			continue;
		}
		const int error = errno;

		if (EAGAIN == error || EWOULDBLOCK == error)
		{
			return;
		}
		if (EMFILE == error || ENFILE == error || ENOBUFS == error || ENOMEM == error)
		{
			sessions_.context().logger.warn("accept: {}; pausing for {} ms", std::strerror(error),
			                                PAUSE_MS);
			paused_ = true;
			(void)uv_poll_stop(poll_.get());
			pause_.start(PAUSE_MS);
			return;
		}
		if (ECONNABORTED != error && EINTR != error)
		{
			sessions_.context().logger.warn("accept: {}", std::strerror(error));
		}
	}
}

/** @brief Checks the limits, then makes a session for an accepted connection. */
void Acceptor::take(int fd, const sockaddr_in& peer) noexcept
{
	UniqueFd owned(fd);
	WorkerContext& context = sessions_.context();
	uv_loop_t* const loop = context.loop.get();
	const std::uint64_t now = uv_now(loop);
	// An IPv4 listener only gives IPv4 peers.
	SessionRegistry::HandshakeTicket ticket = context.registry.begin_handshake(peer.sin_addr, now);

	if (nullptr == ticket)
	{
		++refused_;
		return; // closed before TLS: the client retries later
	}
	loop::HandlePtr<uv_tcp_t> tcp =
	    loop::make_handle<uv_tcp_t>([loop](uv_tcp_t* handle) { return uv_tcp_init(loop, handle); });

	if (nullptr == tcp || 0 != uv_tcp_open(tcp.get(), owned.get()))
	{
		context.logger.warn("accept: can't watch the connection");
		return;
	}
	(void)owned.release(); // the handle closes it now
	(void)uv_tcp_nodelay(tcp.get(), 1);
	try
	{
		(void)sessions_.add(
		    std::make_unique<ServerSession>(sessions_, std::move(ticket), std::move(tcp), now));
	}
	catch (const std::bad_alloc&)
	{
		context.logger.warn("accept: out of memory");
	}
}

std::uint64_t Acceptor::refused() const noexcept
{
	return refused_;
}

bool Acceptor::paused() const noexcept
{
	return paused_;
}

} // namespace vpn::server
