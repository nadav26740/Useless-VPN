#include "vpn/loop/uv.hpp"

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <sys/timerfd.h>
#include <unistd.h>
#include <utility>

namespace vpn::loop
{

EventLoop::EventLoop()
{
	// libuv writes without MSG_NOSIGNAL, so a peer that disconnects early would end the program.
	(void)std::signal(SIGPIPE, SIG_IGN);
	if (0 != uv_loop_init(&loop_))
	{
		throw std::runtime_error("uv_loop_init failed");
	}
}

EventLoop::~EventLoop()
{
	bool open = false;

	uv_walk(
	    &loop_,
	    [](uv_handle_t* handle, void* arg) noexcept
	    {
		    if (0 == uv_is_closing(handle))
		    {
			    *static_cast<bool*>(arg) = true;
			    std::fprintf(stderr, "EventLoop destroyed with an open %s handle\n",
			                 uv_handle_type_name(uv_handle_get_type(handle)));
		    }
	    },
	    &open);
	if (open)
	{
		std::abort();
	}
	while (0 != uv_run(&loop_, UV_RUN_DEFAULT)) // an earlier stop() ends the first run at once
	{
	}
	if (0 != uv_loop_close(&loop_))
	{
		std::fputs("EventLoop could not be closed\n", stderr);
		std::abort();
	}
}

void EventLoop::run() noexcept
{
	uv_run(&loop_, UV_RUN_DEFAULT);
}

void EventLoop::stop() noexcept
{
	uv_stop(&loop_);
}

void Timer::StateCloser::operator()(State* state) const noexcept
{
	uv_close(reinterpret_cast<uv_handle_t*>(&state->handle),
	         [](uv_handle_t* closed) noexcept
	         { const std::unique_ptr<State> owner(static_cast<State*>(closed->data)); });
}

Timer::Timer(EventLoop& loop, std::function<void()> callback)
{
	auto state = std::make_unique<State>();

	if (0 != uv_timer_init(loop.get(), &state->handle))
	{
		throw std::runtime_error("uv_timer_init failed");
	}
	state->handle.data = state.get();
	state->callback = std::move(callback);
	state_.reset(state.release());
}

void Timer::start(std::uint64_t delay_ms, std::uint64_t repeat_ms) noexcept
{
	// The loop's clock stands still during callbacks, so after slow work the timer would fire early.
	uv_update_time(uv_handle_get_loop(reinterpret_cast<uv_handle_t*>(&state_->handle)));
	// Fails only for a closing handle or a missing callback, and neither can happen here.
	(void)uv_timer_start(
	    &state_->handle,
	    [](uv_timer_t* handle) noexcept { static_cast<State*>(handle->data)->callback(); }, delay_ms,
	    repeat_ms);
}

void Timer::stop() noexcept
{
	uv_timer_stop(&state_->handle);
}

void FineTimer::StateCloser::operator()(State* state) const noexcept
{
	uv_close(reinterpret_cast<uv_handle_t*>(&state->handle),
	         [](uv_handle_t* closed) noexcept
	         { const std::unique_ptr<State> owner(static_cast<State*>(closed->data)); });
}

FineTimer::FineTimer(EventLoop& loop, std::function<void()> callback)
{
	auto state = std::make_unique<State>();

	state->fd.reset(::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC));
	if (!state->fd || 0 != uv_poll_init(loop.get(), &state->handle, state->fd.get()))
	{
		throw std::runtime_error("can't create a timerfd");
	}
	state->handle.data = state.get();
	state->callback = std::move(callback);
	state_.reset(state.release());
	if (0 != uv_poll_start(&state_->handle, UV_READABLE,
	                       [](uv_poll_t* handle, int /*status*/, int /*events*/) noexcept
	                       {
		                       auto* const own = static_cast<State*>(handle->data);
		                       std::uint64_t expirations = 0;

		                       if (sizeof(expirations) ==
		                           ::read(own->fd.get(), &expirations, sizeof(expirations)))
		                       {
			                       own->callback();
		                       }
	                       }))
	{
		throw std::runtime_error("can't watch a timerfd");
	}
}

void FineTimer::start(std::uint64_t delay_ns) noexcept
{
	constexpr std::uint64_t NS_PER_S = 1'000'000'000;
	const std::uint64_t delay = std::max<std::uint64_t>(1, delay_ns); // 0 would stop it
	itimerspec when{};

	when.it_value.tv_sec = static_cast<time_t>(delay / NS_PER_S);
	when.it_value.tv_nsec = static_cast<long>(delay % NS_PER_S);
	(void)::timerfd_settime(state_->fd.get(), 0, &when, nullptr); // fails only for bad arguments
}

} // namespace vpn::loop
