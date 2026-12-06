#include "vpn/client/outgoing.hpp"

#include "vpn/protocol.hpp"

#include <cerrno>
#include <unistd.h>
#include <utility>

namespace vpn::client
{

OutgoingModule::OutgoingModule(loop::EventLoop& loop, BufferPool& pool) : loop_(loop), pool_(pool)
{
}

Err OutgoingModule::start(int tun_fd, Packet on_packet, BurstDone on_burst_done, Fatal on_fatal)
{
	if (nullptr != poll_)
	{
		return Err::invalid;
	}
	poll_ = loop::make_handle<uv_poll_t>([this, tun_fd](uv_poll_t* poll)
	                                     { return uv_poll_init(loop_.get(), poll, tun_fd); });
	if (nullptr == poll_)
	{
		return Err::io;
	}
	poll_->data = this;
	on_packet_ = std::move(on_packet);
	on_burst_done_ = std::move(on_burst_done);
	on_fatal_ = std::move(on_fatal);
	if (0 != uv_poll_start(poll_.get(), UV_READABLE,
	                       [](uv_poll_t* poll, int /*status*/, int /*events*/) noexcept
	                       { static_cast<OutgoingModule*>(poll->data)->read_burst(); }))
	{
		poll_.reset();
		return Err::io;
	}
	tun_fd_ = tun_fd;
	return Err::ok;
}

void OutgoingModule::stop() noexcept
{
	poll_.reset();
	tun_fd_ = -1;
}

bool OutgoingModule::started() const noexcept
{
	return nullptr != poll_;
}

/** @brief Reads up to IO_BATCH packets until EAGAIN, then ends the burst. */
void OutgoingModule::read_burst() noexcept
{
	try
	{
		for (std::size_t i = 0; proto::IO_BATCH > i && nullptr != poll_; ++i)
		{
			BufferPtr buffer = pool_.acquire();

			if (nullptr == buffer)
			{
				break; // every buffer is in use: read again on the next wakeup
			}
			const std::span<std::uint8_t> room = buffer->tailroom();
			// Leave room for the tag that sealing adds.
			const ssize_t size = ::read(tun_fd_, room.data(), room.size() - proto::TAG_SIZE);

			if (0 < size)
			{
				(void)buffer->append(static_cast<std::size_t>(size));
				on_packet_(std::move(buffer));
				continue;
			}
			if (0 > size && EINTR == errno)
			{
				continue;
			}
			if (0 > size && (EAGAIN == errno || EWOULDBLOCK == errno))
			{
				break;
			}
			stop();
			on_fatal_("tun0 read error");
			return;
		}
		if (nullptr != poll_)
		{
			on_burst_done_();
		}
	}
	catch (...)
	{
		stop();
		on_fatal_("tun0: an internal error");
	}
}

Err OutgoingModule::write(std::span<const std::uint8_t> packet) noexcept
{
	if (0 > tun_fd_)
	{
		++dropped_;
		return Err::again;
	}
	while (true)
	{
		if (0 <= ::write(tun_fd_, packet.data(), packet.size()))
		{
			++written_;
			return Err::ok;
		}
		if (EAGAIN == errno || EWOULDBLOCK == errno)
		{
			++dropped_; // a full tun0 queue drops the packet, as a full link would
			return Err::again;
		}
		if (EINTR != errno)
		{
			return Err::io;
		}
	}
}

std::uint64_t OutgoingModule::dropped() const noexcept
{
	return dropped_;
}

std::uint64_t OutgoingModule::written() const noexcept
{
	return written_;
}

} // namespace vpn::client
