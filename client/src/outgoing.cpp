#include "vpn/client/outgoing.hpp"

#include <new>
#include <utility>

namespace vpn::client
{

OutgoingModule::OutgoingModule(loop::EventLoop& loop, BufferPool& pool) : loop_(loop), pool_(pool)
{
}

Err OutgoingModule::start(int tun_fd, Packet on_packet, BurstDone on_burst_done, Fatal on_fatal,
                          bool tun_offload)
{
	if (nullptr != poll_)
	{
		return Err::invalid;
	}
	// Counters of an earlier start stay counted.
	if (nullptr != writer_)
	{
		written_ += writer_->written();
		written_bytes_ += writer_->written_bytes();
		writer_dropped_ += writer_->dropped();
	}
	if (nullptr != reader_)
	{
		reader_dropped_ += reader_->dropped();
	}
	try
	{
		reader_ = std::make_unique<os::TunReader>(pool_, tun_offload,
		                                          [this](BufferPtr packet)
		                                          {
			                                          on_packet_(std::move(packet));
			                                          return nullptr != poll_;
		                                          });
		writer_ = std::make_unique<os::TunWriter>(tun_offload);
	}
	catch (const std::bad_alloc&)
	{
		reader_.reset();
		writer_.reset();
		return Err::no_memory;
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
	if (nullptr != writer_)
	{
		writer_->discard();
	}
}

bool OutgoingModule::started() const noexcept
{
	return nullptr != poll_;
}

/** @brief Reads about IO_BATCH packets until EAGAIN, then ends the burst. */
void OutgoingModule::read_burst() noexcept
{
	try
	{
		if (Err::ok != reader_->read_burst(tun_fd_))
		{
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
	if (0 > tun_fd_ || nullptr == writer_)
	{
		++dropped_;
		return Err::again;
	}
	return writer_->write(tun_fd_, packet); // a full tun0 queue drops it, as a full link would
}

Err OutgoingModule::flush() noexcept
{
	return (0 > tun_fd_ || nullptr == writer_) ? Err::ok : writer_->flush(tun_fd_);
}

bool OutgoingModule::coalescing() const noexcept
{
	return nullptr != writer_ && writer_->coalescing();
}

std::uint64_t OutgoingModule::dropped() const noexcept
{
	return dropped_ + writer_dropped_ + reader_dropped_ +
	       ((nullptr == writer_) ? 0 : writer_->dropped()) +
	       ((nullptr == reader_) ? 0 : reader_->dropped());
}

std::uint64_t OutgoingModule::written() const noexcept
{
	return written_ + ((nullptr == writer_) ? 0 : writer_->written());
}

std::uint64_t OutgoingModule::written_bytes() const noexcept
{
	return written_bytes_ + ((nullptr == writer_) ? 0 : writer_->written_bytes());
}

} // namespace vpn::client
