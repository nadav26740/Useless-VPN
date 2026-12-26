#include "test_main.hpp"
#include "vpn/server/udp_pacer.hpp"

#include <cstdint>
#include <utility>
#include <vector>

using namespace vpn;
using server::UdpPacer;

namespace
{

constexpr std::size_t PACKET = 1250; // 10 000 bits: 10 µs at 1000 Mbit/s
constexpr std::uint64_t MS = 1'000'000;
constexpr std::uint64_t START = 5'000 * MS;
constexpr std::uint32_t ALICE = server::make_session_id(0x1234, 0, 5);
constexpr std::uint32_t BOB = server::make_session_id(0x1234, 0, 6);

/** A pacer, its buffers and what it has released. */
struct Rig
{
	BufferPool pool{ UdpPacer::MAX_QUEUED + 8 };
	UdpPacer pacer;
	std::vector<std::pair<std::uint32_t, std::uint8_t>> sent; // session, first byte

	explicit Rig(std::uint32_t rate_mbit) : pacer(rate_mbit)
	{
	}

	bool push(std::uint32_t id, std::uint64_t now, std::uint8_t mark = 0)
	{
		BufferPtr packet = pool.acquire();

		packet->append(PACKET)[0] = mark;
		return pacer.push(id, std::move(packet), now);
	}

	/** @return How many packets went out. */
	std::size_t release(std::uint64_t now)
	{
		const std::size_t before = sent.size();

		pacer.release(now, [this](std::uint32_t id, BufferPtr packet) noexcept
		              { sent.emplace_back(id, packet->data()[0]); });
		return sent.size() - before;
	}
};

} // namespace

TEST(a_burst_leaves_at_the_rate)
{
	Rig rig(1000);

	for (int i = 0; 500 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START, static_cast<std::uint8_t>(i)));
	}
	ASSERT_EQ(100U, rig.release(START)); // 1 ms of credit
	ASSERT_EQ(0U, rig.release(START));
	ASSERT_EQ(100U, rig.release(START + MS));
	ASSERT_EQ(50U, rig.release(START + MS + MS / 2));
	ASSERT_EQ(250U, rig.release(START + 4 * MS)); // a late timer is made up for
	ASSERT_EQ(0U, rig.pacer.queued());
	ASSERT_EQ(UdpPacer::MAX_QUEUED + 8, rig.pool.available());
	for (std::size_t i = 0; rig.sent.size() > i; ++i)
	{
		ASSERT_EQ(static_cast<std::uint8_t>(i), rig.sent[i].second); // in order
	}
}

TEST(a_long_pause_saves_no_more_than_the_limits)
{
	Rig rig(1000);

	for (int i = 0; 1000 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START));
	}
	ASSERT_EQ(100U, rig.release(START));
	ASSERT_EQ(400U, rig.release(START + 1000 * MS)); // 4 ms, not a second
	ASSERT_EQ(400U, rig.release(START + 2000 * MS));
	ASSERT_EQ(100U, rig.release(START + 3000 * MS));
	for (int i = 0; 300 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START + 9000 * MS));
	}
	ASSERT_EQ(100U, rig.release(START + 9000 * MS)); // had nothing waiting: 1 ms
}

TEST(clients_have_their_own_rate_and_queue)
{
	Rig rig(1000);

	ASSERT_EQ(UdpPacer::MAX_CLIENT_QUEUE, rig.pacer.client_queue());
	for (std::size_t i = 0; UdpPacer::MAX_CLIENT_QUEUE > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START));
	}
	ASSERT_TRUE(!rig.push(ALICE, START)); // full
	ASSERT_EQ(1U, rig.pacer.dropped());
	ASSERT_TRUE(rig.push(BOB, START, 7));
	ASSERT_EQ(101U, rig.release(START));
	ASSERT_EQ(BOB, rig.sent.back().first);
	ASSERT_EQ(100U, rig.release(START + MS)); // Bob's empty queue costs Alice nothing
}

TEST(all_queues_together_have_a_limit)
{
	Rig rig(1000);
	std::size_t taken = 0;

	for (std::uint8_t slot = 2; 12 > slot; ++slot)
	{
		for (std::size_t i = 0; UdpPacer::MAX_CLIENT_QUEUE > i; ++i)
		{
			taken += rig.push(server::make_session_id(1, 0, slot), START) ? 1U : 0U;
		}
	}
	ASSERT_EQ(UdpPacer::MAX_QUEUED, taken);
	ASSERT_EQ(8U, rig.pool.available()); // the rest of the worker still has buffers
}

TEST(a_new_session_in_the_slot_gets_no_old_packets)
{
	Rig rig(1000);
	const std::uint32_t next = server::make_session_id(0x9999, 0, 5);

	for (int i = 0; 300 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START, 1));
	}
	ASSERT_TRUE(rig.push(next, START, 2));
	ASSERT_EQ(1U, rig.pacer.queued());
	ASSERT_EQ(1U, rig.release(START));
	ASSERT_EQ(next, rig.sent.back().first);
}

TEST(drain_takes_one_clients_packets)
{
	Rig rig(10);
	std::size_t drained = 0;

	for (int i = 0; 20 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START));
	}
	ASSERT_TRUE(rig.push(BOB, START));
	rig.pacer.drain(ALICE, [&drained](std::uint32_t, BufferPtr) noexcept { ++drained; });
	ASSERT_EQ(20U, drained);
	ASSERT_EQ(1U, rig.pacer.queued());
	ASSERT_TRUE(rig.push(ALICE, START)); // is not listed twice
	ASSERT_EQ(2U, rig.release(START + 10 * MS));
	ASSERT_EQ(0U, rig.pacer.wait_ns());
}

TEST(slow_rates_send_whole_packets_and_say_how_long_to_wait)
{
	Rig rig(1); // a packet takes 10 ms

	ASSERT_EQ(UdpPacer::MIN_CLIENT_QUEUE, rig.pacer.client_queue());
	ASSERT_EQ(0U, rig.pacer.wait_ns());
	for (int i = 0; 60 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, START));
	}
	ASSERT_EQ(1U, rig.release(START));

	std::uint64_t now = START;
	for (int i = 0; 50 > i; ++i)
	{
		const std::uint64_t wait = rig.pacer.wait_ns();

		ASSERT_TRUE(0 < wait && 10 * MS >= wait);
		ASSERT_EQ(0U, rig.release(now + wait - 1));
		now += wait;
		ASSERT_EQ(1U, rig.release(now));
	}
	ASSERT_TRUE(now - START > 480 * MS && now - START <= 500 * MS);
}

TEST(the_highest_rate_does_not_overflow)
{
	Rig rig(UdpPacer::MAX_RATE_MBIT);

	for (int i = 0; 1000 > i; ++i)
	{
		ASSERT_TRUE(rig.push(ALICE, UINT64_MAX / 2));
	}
	ASSERT_EQ(1000U, rig.release(UINT64_MAX / 2)); // 1 ms is 10 000 packets
}
