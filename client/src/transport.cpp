#include "vpn/client/transport.hpp"

#include "vpn/os/wifi.hpp"

#include "vpn/loop/stream.hpp"

#include <cerrno>
#include <memory>
#include <sys/socket.h>
#include <utility>

namespace vpn::client
{

TcpTransport::TcpTransport(loop::EventLoop& loop) : loop_(loop)
{
}

TcpTransport::~TcpTransport()
{
	forget_connect(); // tcp_ closes at once and cancels the connect
}

void TcpTransport::forget_connect() noexcept
{
	if (nullptr != connecting_)
	{
		connecting_->owner = nullptr;
		connecting_ = nullptr;
	}
}

Err TcpTransport::connect(const sockaddr_in& server, Connected on_connected, Received on_received,
                          Ended on_ended)
{
	if (nullptr != tcp_ || nullptr != connecting_)
	{
		return Err::invalid;
	}
	tcp_ = loop::make_handle<uv_tcp_t>([this](uv_tcp_t* tcp) { return uv_tcp_init(loop_.get(), tcp); });
	if (nullptr == tcp_)
	{
		return Err::io;
	}
	tcp_->data = this;
	on_connected_ = std::move(on_connected);
	on_received_ = std::move(on_received);
	on_ended_ = std::move(on_ended);

	auto request = std::make_unique<ConnectRequest>();

	request->owner = this;
	request->request.data = request.get();
	if (0 != uv_tcp_connect(&request->request, tcp_.get(), reinterpret_cast<const sockaddr*>(&server),
	                        [](uv_connect_t* done, int status) noexcept
	                        {
		                        const std::unique_ptr<ConnectRequest> owned(
		                            static_cast<ConnectRequest*>(done->data));

		                        if (nullptr != owned->owner)
		                        {
			                        owned->owner->on_connect(status);
		                        }
	                        }))
	{
		tcp_.reset();
		return Err::io;
	}
	connecting_ = request.release(); // libuv's until the callback
	return Err::ok;
}

void TcpTransport::on_connect(int status) noexcept
{
	connecting_ = nullptr;
	if (0 == status)
	{
		(void)uv_tcp_nodelay(tcp_.get(), 1);
		status = uv_read_start(
		    reinterpret_cast<uv_stream_t*>(tcp_.get()),
		    [](uv_handle_t* handle, std::size_t /*suggested*/, uv_buf_t* buffer) noexcept
		    {
			    auto* const self = static_cast<TcpTransport*>(handle->data);

			    *buffer = uv_buf_init(self->received_.data(),
			                          static_cast<unsigned>(self->received_.size()));
		    },
		    [](uv_stream_t* stream, ssize_t size, const uv_buf_t* /*buffer*/) noexcept
		    { static_cast<TcpTransport*>(stream->data)->on_read(size); });
	}
	connected_ = 0 == status;
	try
	{
		on_connected_(connected_ ? Err::ok : Err::io);
	}
	catch (...)
	{
		connected_ = false; // the owner sees the failure through its own state
	}
}

void TcpTransport::on_read(ssize_t size) noexcept
{
	if (0 == size || !connected_)
	{
		return;
	}
	try
	{
		if (0 < size)
		{
			on_received_({ reinterpret_cast<const std::uint8_t*>(received_.data()),
			               static_cast<std::size_t>(size) });
			return;
		}
		connected_ = false;
		(void)uv_read_stop(reinterpret_cast<uv_stream_t*>(tcp_.get()));
		on_ended_((UV_EOF == size) ? "the server closed the connection"
		                           : uv_strerror(static_cast<int>(size)));
	}
	catch (...)
	{
		connected_ = false;
	}
}

Err TcpTransport::write(std::vector<std::uint8_t> bytes) noexcept
{
	if (!connected_ || nullptr == tcp_)
	{
		return Err::closed;
	}
	return loop::write_owned(*reinterpret_cast<uv_stream_t*>(tcp_.get()), std::move(bytes))
	           ? Err::ok
	           : Err::closed;
}

std::size_t TcpTransport::queued() const noexcept
{
	return (nullptr == tcp_)
	           ? 0
	           : uv_stream_get_write_queue_size(reinterpret_cast<const uv_stream_t*>(tcp_.get()));
}

void TcpTransport::close(std::uint64_t linger_ms) noexcept
{
	forget_connect();
	if (connected_)
	{
		connected_ = false;
		loop::close_after_writes(loop_.get(), std::move(tcp_), linger_ms);
		return;
	}
	tcp_.reset();
}

UdpTransport::UdpTransport(loop::EventLoop& loop, BufferPool& pool) : loop_(loop), pool_(pool)
{
}

Err UdpTransport::open(const sockaddr_in& server, Received on_received, BurstDone on_burst_done,
                       bool offload)
{
	if (fd_)
	{
		return Err::invalid;
	}
	UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));

	if (!fd || 0 != ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&server), sizeof(server)))
	{
		return Err::io;
	}
	const int raw = fd.get();
	const bool gro = offload && os::enable_udp_gro(raw);

	// Best effort: the client runs as root, so only an unusual kernel leaves them small.
	(void)os::set_udp_buffers(raw, os::UDP_SOCKET_BUFFER);

	try
	{
		receiver_ = std::make_unique<os::UdpReceiver>(
		    pool_, gro,
		    [this, delivered = std::size_t{ 0 }](BufferPtr datagram, const sockaddr_in&) mutable
		    { return deliver(std::move(datagram), ++delivered); });
	}
	catch (const std::bad_alloc&)
	{
		return Err::no_memory;
	}
	poll_ = loop::make_handle<uv_poll_t>([this, raw](uv_poll_t* poll)
	                                     { return uv_poll_init(loop_.get(), poll, raw); });
	if (nullptr == poll_)
	{
		receiver_.reset();
		return Err::io;
	}
	poll_->data = this;
	if (0 != uv_poll_start(poll_.get(), UV_READABLE,
	                       [](uv_poll_t* poll, int /*status*/, int /*events*/) noexcept
	                       { static_cast<UdpTransport*>(poll->data)->read_burst(); }))
	{
		poll_.reset();
		receiver_.reset();
		return Err::io;
	}
	fd_ = std::move(fd);
	on_received_ = std::move(on_received);
	on_burst_done_ = std::move(on_burst_done);
	sender_ = os::UdpSender(offload && os::udp_gso_supported(raw));
	gro_ = gro;
	return Err::ok;
}

bool UdpTransport::deliver(BufferPtr datagram, std::size_t count) noexcept
{
	try
	{
		on_received_(std::move(datagram));
	}
	catch (...)
	{
		++dropped_; // nothing may leave a libuv callback
	}
	// A GRO read can be hundreds of datagrams: what they made goes out every IO_BATCH.
	if (nullptr != poll_ && 0 == count % proto::IO_BATCH)
	{
		burst_done();
	}
	return nullptr != poll_;
}

void UdpTransport::burst_done() noexcept
{
	if (nullptr == poll_ || !on_burst_done_)
	{
		return;
	}
	try
	{
		on_burst_done_();
	}
	catch (...)
	{
		++dropped_; // nothing may leave a libuv callback
	}
}

/** @brief Reads about IO_BATCH datagrams with one recvmmsg. */
void UdpTransport::read_burst() noexcept
{
	try
	{
		if (0 < receiver_->read_burst(fd_.get()))
		{
			burst_done();
		}
	}
	catch (...)
	{
		++dropped_; // the sink catches its own; this is only for safety
	}
}

void UdpTransport::queue(BufferPtr datagram, std::size_t ip_bytes) noexcept
{
	if (!fd_ || nullptr == datagram)
	{
		count_unsent(ip_bytes);
		return;
	}
	if (queued_.size() == queued_count_)
	{
		flush();
	}
	queued_[queued_count_] = std::move(datagram);
	queued_bytes_[queued_count_] = ip_bytes;
	++queued_count_;
}

void UdpTransport::flush() noexcept
{
	// The client flushes after every datagram it receives, so an empty queue must cost nothing.
	if (0 == queued_count_)
	{
		return;
	}
	std::array<os::OutDatagram, proto::IO_BATCH> out;

	for (std::size_t i = 0; queued_count_ > i; ++i)
	{
		out[i] = { queued_[i]->data(), nullptr };
	}
	// EAGAIN or an error drops the rest.
	const std::size_t sent =
	    queued_count_ - sender_.send(fd_.get(), std::span(out).first(queued_count_));

	for (std::size_t i = 0; queued_count_ > i; ++i)
	{
		if (sent <= i)
		{
			count_unsent(queued_bytes_[i]);
		}
		queued_[i].reset();
	}
	queued_count_ = 0;
}

void UdpTransport::close() noexcept
{
	for (BufferPtr& datagram : queued_)
	{
		datagram.reset();
	}
	queued_count_ = 0;
	poll_.reset(); // stops polling before the fd closes
	if (nullptr != receiver_)
	{
		dropped_ += receiver_->dropped(); // the count outlives the socket
		receiver_.reset();
	}
	fd_.reset();
}

std::string UdpTransport::interface() const
{
	return os::interface_of(fd_.get());
}

bool UdpTransport::is_open() const noexcept
{
	return static_cast<bool>(fd_);
}

std::uint64_t UdpTransport::dropped() const noexcept
{
	return dropped_ + ((nullptr == receiver_) ? 0 : receiver_->dropped());
}

void UdpTransport::count_unsent(std::size_t ip_bytes) noexcept
{
	++dropped_;
	if (0 != ip_bytes)
	{
		++unsent_;
		unsent_bytes_ += ip_bytes;
	}
}

std::uint64_t UdpTransport::unsent() const noexcept
{
	return unsent_;
}

std::uint64_t UdpTransport::unsent_bytes() const noexcept
{
	return unsent_bytes_;
}

bool UdpTransport::offload() const noexcept
{
	return fd_ && sender_.gso() && gro_;
}

} // namespace vpn::client
