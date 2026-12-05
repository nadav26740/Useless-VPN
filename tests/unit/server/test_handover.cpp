#include "test_main.hpp"
#include "vpn/server/handover.hpp"

#include <atomic>
#include <thread>
#include <vector>

using namespace vpn;
using server::HandoverQueue;

namespace
{

std::vector<std::uint8_t> packet(std::uint8_t first, std::size_t size = 40)
{
	std::vector<std::uint8_t> out(size, 0x45);

	out[0] = first;
	return out;
}

} // namespace

TEST(packets_cross_threads_in_order)
{
	constexpr int COUNT = 2000;
	HandoverQueue queue(64);
	std::atomic<int> received{ 0 };
	std::atomic<bool> ordered{ true };
	std::atomic<bool> ready{ false };

	std::jthread worker(
	    [&]
	    {
		    loop::EventLoop loop;
		    loop::Timer check(loop,
		                      [&]
		                      {
			                      if (COUNT == received.load())
			                      {
				                      queue.detach();
				                      check.stop();
			                      }
		                      });

		    EXPECT_EQ(Err::ok, queue.attach(loop,
		                                    [&](std::span<const std::uint8_t> bytes)
		                                    {
			                                    const int n = received.fetch_add(1);

			                                    if (static_cast<std::uint8_t>(n) != bytes[0])
			                                    {
				                                    ordered = false;
			                                    }
		                                    }));
		    check.start(1, 1);
		    ready = true;
		    loop.run();
	    });

	while (!ready)
	{
		std::this_thread::yield();
	}
	for (int sent = 0; COUNT > sent;)
	{
		if (queue.push(packet(static_cast<std::uint8_t>(sent))))
		{
			++sent;
		}
		else
		{
			std::this_thread::yield(); // full: let the worker catch up
		}
	}
	worker.join();
	ASSERT_EQ(COUNT, received.load());
	ASSERT_TRUE(ordered.load());
}

TEST(a_full_queue_drops_and_counts)
{
	HandoverQueue queue(2);

	ASSERT_TRUE(queue.push(packet(1)));
	ASSERT_TRUE(queue.push(packet(2)));
	ASSERT_TRUE(!queue.push(packet(3)));
	ASSERT_EQ(1U, queue.dropped());
}

TEST(queued_packets_arrive_after_attach)
{
	HandoverQueue queue(4);
	loop::EventLoop loop;
	std::vector<std::uint8_t> firsts;

	ASSERT_TRUE(queue.push(packet(7)));
	ASSERT_TRUE(queue.push(packet(8, proto::MAX_MTU)));
	ASSERT_EQ(Err::ok, queue.attach(loop,
	                                [&](std::span<const std::uint8_t> bytes)
	                                {
		                                firsts.push_back(bytes[0]);
		                                if (2 == firsts.size())
		                                {
			                                queue.detach();
		                                }
	                                }));
	ASSERT_EQ(Err::invalid, queue.attach(loop, {}));
	loop.run();
	ASSERT_TRUE((std::vector<std::uint8_t>{ 7, 8 } == firsts));
	ASSERT_TRUE(!queue.push(packet(9))); // detached
}

TEST(closed_queues_and_large_packets_are_refused)
{
	HandoverQueue queue(4);

	ASSERT_TRUE(!queue.push(packet(1, proto::MAX_MTU + 1)));
	queue.close();
	ASSERT_TRUE(!queue.push(packet(1)));
	ASSERT_EQ(0U, queue.dropped());
}
