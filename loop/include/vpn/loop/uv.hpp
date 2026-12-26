/**
 * @file uv.hpp
 * @brief Owners for libuv loops, handles and timers.
 *
 * Rules for all libuv code (SRD/docs/06-build-and-conventions.md §4):
 * - A handle is used only on the thread that runs its loop. uv_async_send is the only exception.
 * - The loop outlives every handle made on it.
 * - No exception may leave a libuv callback, so callbacks are noexcept.
 * - A write request owns its data and never holds a raw pointer to a session.
 */
#ifndef VPN_LOOP_UV_HPP
#define VPN_LOOP_UV_HPP

#include "vpn/error.hpp"
#include "vpn/unique_fd.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <uv.h>

namespace vpn::loop
{

/** Owns a uv_loop_t. Every handle must have been released before it is destroyed. */
class EventLoop
{
public:
	/**
	 * @brief Creates the loop. Makes the process ignore SIGPIPE, as libuv needs. Throws
	 *        std::runtime_error when libuv fails.
	 */
	EventLoop();

	/**
	 * @brief Runs the close callbacks of released handles, then closes the loop. Aborts the program
	 *        if a handle is still open, because its owner would later use freed memory.
	 */
	~EventLoop();

	EventLoop(const EventLoop&) = delete;
	EventLoop& operator=(const EventLoop&) = delete;

	/** @return The libuv loop, for uv_*_init(). */
	[[nodiscard]] uv_loop_t* get() noexcept
	{
		return &loop_;
	}

	/** @brief Runs until stop() is called or no active handle is left. */
	void run() noexcept;

	/** @brief Makes run() return. Call on the loop's thread. */
	void stop() noexcept;

private:
	uv_loop_t loop_{};
};

/** Closes a libuv handle and frees it in the close callback, as libuv requires. */
template <class Handle>
struct HandleCloser
{
	void operator()(Handle* handle) const noexcept
	{
		uv_close(reinterpret_cast<uv_handle_t*>(handle),
		         [](uv_handle_t* closed) noexcept
		         { const std::unique_ptr<Handle> owner(reinterpret_cast<Handle*>(closed)); });
	}
};

/** Owns an initialised libuv handle, e.g. HandlePtr<uv_tcp_t>. Release it on the loop's thread. */
template <class Handle>
using HandlePtr = std::unique_ptr<Handle, HandleCloser<Handle>>;

/**
 * @brief Creates a handle.
 * @param init Callable that initialises a Handle*, e.g. [&](uv_tcp_t* h) { return uv_tcp_init(l, h); }.
 * @return The handle, or nullptr when init returns an error.
 */
template <class Handle, class Init>
HandlePtr<Handle> make_handle(Init&& init)
{
	auto handle = std::make_unique<Handle>();

	if (0 != std::forward<Init>(init)(handle.get()))
	{
		return nullptr;
	}
	return HandlePtr<Handle>(handle.release());
}

/** A timer with a std::function callback. The callback may destroy the timer. */
class Timer
{
public:
	/**
	 * @brief Creates a stopped timer. Throws std::runtime_error when libuv fails.
	 * @param loop Loop that runs the timer.
	 * @param callback Called on the loop's thread. It must not throw.
	 */
	Timer(EventLoop& loop, std::function<void()> callback);

	/**
	 * @brief Starts or restarts the timer.
	 * @param delay_ms Time until the first call.
	 * @param repeat_ms Time between later calls. 0 means call once.
	 */
	void start(std::uint64_t delay_ms, std::uint64_t repeat_ms = 0) noexcept;

	/** @brief Stops the timer. It can be started again. */
	void stop() noexcept;

private:
	struct State
	{
		uv_timer_t handle{}; // must be first: the handle's address is the State's address
		std::function<void()> callback;
	};

	struct StateCloser
	{
		void operator()(State* state) const noexcept;
	};

	std::unique_ptr<State, StateCloser> state_;
};

/**
 * A one-shot timer for less than a millisecond, which Timer can't do. It uses a timerfd. The
 * callback may destroy the timer.
 */
class FineTimer
{
public:
	/**
	 * @brief Creates a stopped timer. Throws std::runtime_error when the system refuses it.
	 * @param loop Loop that runs the timer.
	 * @param callback Called on the loop's thread. It must not throw.
	 */
	FineTimer(EventLoop& loop, std::function<void()> callback);

	/**
	 * @brief Starts or restarts the timer.
	 * @param delay_ns Time until the call. 0 counts as 1.
	 */
	void start(std::uint64_t delay_ns) noexcept;

private:
	struct State
	{
		uv_poll_t handle{};
		UniqueFd fd;
		std::function<void()> callback;
	};

	struct StateCloser
	{
		void operator()(State* state) const noexcept;
	};

	std::unique_ptr<State, StateCloser> state_;
};

} // namespace vpn::loop

#endif // VPN_LOOP_UV_HPP
