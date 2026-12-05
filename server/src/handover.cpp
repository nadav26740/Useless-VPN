#include "vpn/server/handover.hpp"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace vpn::server
{

HandoverQueue::HandoverQueue(std::size_t capacity) : slots_(capacity)
{
	if (0 == capacity)
	{
		throw std::invalid_argument("handover queue: capacity 0");
	}
}

Err HandoverQueue::attach(loop::EventLoop& loop, Handler handler)
{
	const std::lock_guard lock(mutex_);

	if (nullptr != wakeup_ || detached_)
	{
		return Err::invalid;
	}
	wakeup_ = loop::make_handle<uv_async_t>([&loop](uv_async_t* handle)
	                                        { return uv_async_init(loop.get(), handle, on_wakeup); });
	if (nullptr == wakeup_)
	{
		return Err::io;
	}
	wakeup_->data = this;
	handler_ = std::move(handler);
	if (0 != count_)
	{
		uv_async_send(wakeup_.get());
	}
	return Err::ok;
}

void HandoverQueue::detach() noexcept
{
	loop::HandlePtr<uv_async_t> wakeup; // closed without the lock
	const std::lock_guard lock(mutex_);

	detached_ = true;
	wakeup = std::move(wakeup_);
}

void HandoverQueue::close() noexcept
{
	const std::lock_guard lock(mutex_);

	closed_ = true;
}

bool HandoverQueue::push(std::span<const std::uint8_t> packet) noexcept
{
	const std::lock_guard lock(mutex_);

	if (closed_ || detached_ || proto::MAX_MTU < packet.size())
	{
		return false;
	}
	if (slots_.size() == count_)
	{
		++dropped_;
		return false;
	}
	Slot& slot = slots_[(head_ + count_) % slots_.size()];

	std::ranges::copy(packet, slot.data.begin());
	slot.size = packet.size();
	++count_;
	if (nullptr != wakeup_)
	{
		// Under the lock, so that detach() can't close the handle in between.
		uv_async_send(wakeup_.get());
	}
	return true;
}

std::uint64_t HandoverQueue::dropped() const noexcept
{
	const std::lock_guard lock(mutex_);

	return dropped_;
}

void HandoverQueue::on_wakeup(uv_async_t* handle) noexcept
{
	static_cast<HandoverQueue*>(handle->data)->deliver();
}

/**
 * @brief Handles the packets that are queued now. Producers only write behind them, so they are
 *        read without the lock.
 */
void HandoverQueue::deliver() noexcept
{
	std::size_t first = 0;
	std::size_t taken = 0;

	{
		const std::lock_guard lock(mutex_);

		first = head_;
		taken = count_;
	}
	for (std::size_t i = 0; taken > i && !detached_; ++i) // only this thread sets detached_
	{
		const Slot& slot = slots_[(first + i) % slots_.size()];

		handler_(std::span(slot.data).first(slot.size));
	}
	const std::lock_guard lock(mutex_);

	head_ = (head_ + taken) % slots_.size();
	count_ -= taken;
}

} // namespace vpn::server
