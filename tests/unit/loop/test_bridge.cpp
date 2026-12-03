#include "test_main.hpp"
#include "vpn/loop/bridge.hpp"

#include <memory>
#include <thread>
#include <variant>

using namespace vpn;

namespace
{

struct Stop
{
};

using Number = std::unique_ptr<int>; // move-only
using Command = std::variant<Number, Stop>;
using Event = std::variant<Number>;
using TestBridge = loop::Bridge<Command, Event>;

/** Calls send() on a channel when it is destroyed. */
struct SendsWhenDestroyed
{
	explicit SendsWhenDestroyed(loop::Channel<std::unique_ptr<SendsWhenDestroyed>>& target,
	                            Err& out) noexcept
	    : channel(target), result(out)
	{
	}

	~SendsWhenDestroyed()
	{
		result = channel.send(nullptr);
	}

	SendsWhenDestroyed(const SendsWhenDestroyed&) = delete;
	SendsWhenDestroyed& operator=(const SendsWhenDestroyed&) = delete;

	loop::Channel<std::unique_ptr<SendsWhenDestroyed>>& channel;
	Err& result;
};

void run_worker(TestBridge& bridge)
{
	loop::EventLoop loop;
	const auto handle = [&bridge](Command command)
	{
		if (std::holds_alternative<Stop>(command))
		{
			bridge.commands.detach();
			return;
		}
		EXPECT_EQ(Err::ok, bridge.events.send(std::move(std::get<Number>(command))));
	};

	EXPECT_EQ(Err::ok, bridge.commands.attach(loop, handle));
	loop.run();
}

} // namespace

TEST(messages_cross_both_ways_in_order)
{
	constexpr int COUNT = 20000;
	loop::EventLoop loop;
	TestBridge bridge;
	int expected = 0;
	const auto handle = [&](const Event& event)
	{
		EXPECT_EQ(expected, *std::get<Number>(event));
		if (COUNT == ++expected)
		{
			EXPECT_EQ(Err::ok, bridge.commands.send(Stop{}));
			bridge.events.detach();
		}
	};

	ASSERT_EQ(Err::ok, bridge.events.attach(loop, handle));
	// The first ones are queued before the worker attaches, and none is ever refused.
	for (int i = 0; COUNT / 2 > i; ++i)
	{
		ASSERT_EQ(Err::ok, bridge.commands.send(std::make_unique<int>(i)));
	}
	std::jthread worker([&bridge] { run_worker(bridge); });
	for (int i = COUNT / 2; COUNT > i; ++i)
	{
		EXPECT_EQ(Err::ok, bridge.commands.send(std::make_unique<int>(i)));
	}
	loop.run();
	worker.join();
	ASSERT_EQ(COUNT, expected);
	ASSERT_EQ(Err::closed, bridge.commands.send(Stop{}));
	ASSERT_EQ(Err::closed, bridge.events.send(std::make_unique<int>(0)));
}

TEST(one_wakeup_delivers_everything)
{
	loop::EventLoop loop;
	loop::Channel<int> channel;
	int sum = 0;

	ASSERT_EQ(Err::ok, channel.attach(loop, [&sum](int value) { sum += value; }));
	for (int i = 0; 1000 > i; ++i)
	{
		ASSERT_EQ(Err::ok, channel.send(1));
	}
	uv_run(loop.get(), UV_RUN_NOWAIT);
	ASSERT_EQ(1000, sum);
	channel.detach();
}

TEST(detach_in_the_handler_stops_delivery)
{
	loop::EventLoop loop;
	loop::Channel<int> channel;
	int calls = 0;
	const auto handle = [&](int)
	{
		++calls;
		channel.detach();
	};

	ASSERT_EQ(Err::ok, channel.attach(loop, handle));
	ASSERT_EQ(Err::ok, channel.send(1));
	ASSERT_EQ(Err::ok, channel.send(2));
	loop.run();
	ASSERT_EQ(1, calls);
	ASSERT_EQ(Err::closed, channel.send(3));
}

TEST(a_channel_attaches_once)
{
	loop::EventLoop loop;
	loop::Channel<int> channel;

	ASSERT_EQ(Err::ok, channel.attach(loop, [](int) {}));
	ASSERT_EQ(Err::invalid, channel.attach(loop, [](int) {}));
	channel.detach();
	channel.detach();
	ASSERT_EQ(Err::invalid, channel.attach(loop, [](int) {}));
}

TEST(undelivered_messages_are_destroyed)
{
	loop::Channel<std::unique_ptr<SendsWhenDestroyed>> channel;
	Err result = Err::ok;

	ASSERT_EQ(Err::ok, channel.send(std::make_unique<SendsWhenDestroyed>(channel, result)));
	channel.detach();
	ASSERT_EQ(Err::closed, result); // and no deadlock
}

TEST(sending_while_the_receiver_detaches)
{
	for (int round = 0; 200 > round; ++round)
	{
		loop::Channel<Number> channel;
		loop::EventLoop loop;
		std::jthread sender(
		    [&channel]
		    {
			    while (Err::ok == channel.send(std::make_unique<int>(1)))
			    {
			    }
		    });

		EXPECT_EQ(Err::ok, channel.attach(loop, [&channel](const Number&) { channel.detach(); }));
		loop.run();
		sender.join();
	}
}
