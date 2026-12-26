#include "test_main.hpp"
#include "vpn/loop/uv.hpp"

#include <memory>
#include <optional>

using namespace vpn;

TEST(timer_fires_and_repeats)
{
	loop::EventLoop loop;
	int calls = 0;
	std::optional<loop::Timer> timer;

	timer.emplace(loop,
	              [&]
	              {
		              if (3 == ++calls)
		              {
			              timer->stop();
		              }
	              });
	timer->start(1, 1);
	loop.run();
	ASSERT_EQ(3, calls);
}

TEST(timer_can_destroy_itself_in_its_callback)
{
	loop::EventLoop loop;
	auto token = std::make_shared<int>(0);
	std::optional<loop::Timer> timer;

	timer.emplace(loop,
	              [&timer, &token, copy = token]
	              {
		              timer.reset();
		              *copy = 1; // the callback's captures must still be alive here
		              EXPECT_EQ(1, *token);
	              });
	timer->start(1);
	loop.run();
	ASSERT_TRUE(!timer.has_value());
	ASSERT_EQ(1, token.use_count()); // the timer's copy is gone, so nothing leaked
}

TEST(released_handles_are_closed_by_the_loop)
{
	loop::EventLoop loop;
	auto handle =
	    loop::make_handle<uv_tcp_t>([&](uv_tcp_t* tcp) { return uv_tcp_init(loop.get(), tcp); });

	ASSERT_TRUE(nullptr != handle);
	handle.reset(); // ASan reports a leak here if the close callback doesn't free it
}

TEST(loop_can_be_destroyed_after_an_early_stop)
{
	loop::EventLoop loop;
	std::optional<loop::Timer> timer;

	timer.emplace(loop, [] {});
	timer.reset();
	loop.stop(); // the destructor must still run the timer's close callback
}

TEST(make_handle_reports_failure)
{
	ASSERT_TRUE(nullptr == loop::make_handle<uv_tcp_t>([](uv_tcp_t*) { return UV_EINVAL; }));
}

TEST(fine_timer_waits_less_than_a_millisecond_and_can_destroy_itself)
{
	loop::EventLoop loop;
	std::optional<loop::FineTimer> timer;
	int calls = 0;
	std::uint64_t first = 0;
	const std::uint64_t start = uv_hrtime();

	timer.emplace(loop,
	              [&]
	              {
		              ++calls;
		              if (1 == calls)
		              {
			              first = uv_hrtime() - start;
			              timer->start(0); // 0 means at once, not never
			              return;
		              }
		              timer.reset(); // the loop has nothing left and ends
	              });
	timer->start(300'000);
	loop.run();
	ASSERT_EQ(2, calls);
	ASSERT_TRUE(300'000 <= first);
}
