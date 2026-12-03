/**
 * @file bridge.hpp
 * @brief Typed messages between the main thread and one worker thread, each with its own loop.
 *
 * @code
 * struct Stop {};
 * struct Stopped {};
 * using WorkerBridge = loop::Bridge<std::variant<Stop>, std::variant<Stopped>>;
 *
 * bridge.events.attach(main_loop, [&](auto event) { ... });       // main thread
 * bridge.commands.attach(worker_loop, [&](auto command) { ... }); // worker thread
 * bridge.commands.send(Stop{});                                   // main thread
 * @endcode
 *
 * Each receiver must detach before its loop and the bridge are destroyed.
 */
#ifndef VPN_LOOP_BRIDGE_HPP
#define VPN_LOOP_BRIDGE_HPP

#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"

#include <functional>
#include <mutex>
#include <utility>
#include <uv.h>
#include <vector>

namespace vpn::loop
{

/**
 * One direction of a Bridge. Messages arrive in the order they were sent. The queue has no limit,
 * because control messages must never be refused, so don't send packets through it.
 */
template <class Message>
class Channel
{
public:
	/** Called on the receiving loop's thread, once per message. It must not throw. */
	using Handler = std::function<void(Message)>;

	Channel() = default;
	~Channel() = default;
	Channel(const Channel&) = delete;
	Channel& operator=(const Channel&) = delete;

	/**
	 * @brief Starts receiving, beginning with the messages that are already queued. Call on the
	 *        receiving loop's thread. A channel can be attached only once.
	 * @param loop The receiver's loop. The channel keeps it running until detach().
	 * @param handler Message handler. It lives as long as the channel.
	 * @return Err::ok, Err::invalid when the channel was attached or detached before, or Err::io
	 *         when libuv fails.
	 */
	Err attach(EventLoop& loop, Handler handler)
	{
		const std::lock_guard lock(mutex_);

		if (nullptr != wakeup_ || detached_)
		{
			return Err::invalid;
		}
		wakeup_ = make_handle<uv_async_t>([&loop](uv_async_t* handle)
		                                  { return uv_async_init(loop.get(), handle, on_wakeup); });
		if (nullptr == wakeup_)
		{
			return Err::io;
		}
		wakeup_->data = this;
		handler_ = std::move(handler);
		if (!queue_.empty())
		{
			uv_async_send(wakeup_.get());
		}
		return Err::ok;
	}

	/**
	 * @brief Stops receiving for good and destroys undelivered messages. Call on the receiving loop's
	 *        thread. The handler may call it too, and then gets no further message.
	 */
	void detach() noexcept
	{
		std::vector<Message> undelivered; // destroyed without the lock: destructors may send
		HandlePtr<uv_async_t> wakeup;
		const std::lock_guard lock(mutex_);

		detached_ = true;
		undelivered.swap(queue_);
		wakeup = std::move(wakeup_);
	}

	/**
	 * @brief Queues a message and wakes the receiver. Call from any thread.
	 * @param message The message, destroyed when the receiver has detached.
	 * @return Err::ok, or Err::closed when the receiver has detached.
	 */
	Err send(Message message)
	{
		const std::lock_guard lock(mutex_);

		if (detached_)
		{
			return Err::closed;
		}
		queue_.push_back(std::move(message));
		if (nullptr != wakeup_)
		{
			// Under the lock, so that detach() can't close the handle in between.
			uv_async_send(wakeup_.get());
		}
		return Err::ok;
	}

private:
	static void on_wakeup(uv_async_t* handle) noexcept
	{
		static_cast<Channel*>(handle->data)->deliver();
	}

	/** @brief Handles everything that is queued now. Later messages cause another wakeup. */
	void deliver()
	{
		std::vector<Message> batch;

		{
			const std::lock_guard lock(mutex_);
			batch.swap(queue_);
		}
		for (Message& message : batch)
		{
			if (detached_) // only this thread changes it
			{
				return;
			}
			handler_(std::move(message));
		}
	}

	std::mutex mutex_;
	std::vector<Message> queue_;
	HandlePtr<uv_async_t> wakeup_;
	Handler handler_;
	bool detached_ = false;
};

/** Connects main and one worker. Command and Event are usually std::variant. */
template <class Command, class Event>
struct Bridge
{
	Channel<Command> commands; /**< From main to the worker. */
	Channel<Event> events;     /**< From the worker to main. */
};

} // namespace vpn::loop

#endif // VPN_LOOP_BRIDGE_HPP
