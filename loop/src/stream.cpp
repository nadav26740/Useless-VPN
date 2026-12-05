#include "vpn/loop/stream.hpp"

#include <memory>
#include <new>
#include <utility>

namespace vpn::loop
{

namespace
{

/** A write and the bytes it sends. */
struct WriteRequest
{
	uv_write_t request{};
	std::vector<std::uint8_t> bytes;
};

/** A connection that sends what's queued, then closes. It owns itself until then. */
struct Closer
{
	uv_shutdown_t request{};
	HandlePtr<uv_tcp_t> tcp;
	HandlePtr<uv_timer_t> timer;
};

} // namespace

bool write_owned(uv_stream_t& stream, std::vector<std::uint8_t> bytes) noexcept
{
	if (bytes.empty())
	{
		return true;
	}
	try
	{
		auto write = std::make_unique<WriteRequest>();

		write->bytes = std::move(bytes);
		const uv_buf_t buffer = uv_buf_init(reinterpret_cast<char*>(write->bytes.data()),
		                                    static_cast<unsigned>(write->bytes.size()));
		WriteRequest* const pending = write.get();

		pending->request.data = write.release(); // the callback owns it, unless uv_write fails
		if (0 != uv_write(&pending->request, &stream, &buffer, 1,
		                  [](uv_write_t* request, int /*status*/) noexcept
		                  { const std::unique_ptr<WriteRequest> owner(
			                    static_cast<WriteRequest*>(request->data)); }))
		{
			write.reset(pending);
			return false;
		}
		return true;
	}
	catch (const std::bad_alloc&)
	{
		return false;
	}
}

void close_after_writes(uv_loop_t* loop, HandlePtr<uv_tcp_t> tcp, std::uint64_t linger_ms) noexcept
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
		    make_handle<uv_timer_t>([loop](uv_timer_t* timer) { return uv_timer_init(loop, timer); });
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
		                     linger_ms, 0);
		Closer* const raw = closer.get();

		raw->request.data = closer.release(); // the callback runs later and takes it back
	}
	catch (const std::bad_alloc&)
	{
		return; // whatever was made closes at once
	}
}

} // namespace vpn::loop
