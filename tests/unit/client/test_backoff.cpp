#include "test_main.hpp"
#include "vpn/client/backoff.hpp"
#include "vpn/protocol.hpp"

#include <array>
#include <cstdint>
#include <set>

using namespace vpn;
using client::BackoffPolicy;

TEST(ceilings_double_up_to_the_maximum)
{
	BackoffPolicy longest([] { return UINT32_MAX; });
	constexpr std::array<std::uint64_t, 9> CEILINGS{ 1000,  2000,  4000,  8000, 16000,
		                                             32000, 60000, 60000, 60000 };

	for (const std::uint64_t ceiling : CEILINGS)
	{
		ASSERT_EQ(ceiling, longest.ceiling_ms());
		const std::uint64_t delay = longest.next_delay_ms();
		ASSERT_TRUE(ceiling >= delay && ceiling - 1 <= delay);
	}
}

TEST(the_shortest_delay_is_half_the_ceiling)
{
	BackoffPolicy shortest([] { return 0U; });

	ASSERT_EQ(500U, shortest.next_delay_ms());
	ASSERT_EQ(1000U, shortest.next_delay_ms());
	ASSERT_EQ(2000U, shortest.next_delay_ms());
}

TEST(reset_starts_again)
{
	BackoffPolicy policy([] { return 0x80000000U; });

	ASSERT_EQ(750U, policy.next_delay_ms());
	(void)policy.next_delay_ms();
	(void)policy.next_delay_ms();
	policy.reset();
	ASSERT_EQ(proto::BACKOFF_INITIAL_MS, policy.ceiling_ms());
	ASSERT_EQ(750U, policy.next_delay_ms());
}

TEST(real_delays_are_spread_inside_their_range)
{
	std::set<std::uint64_t> seen;

	for (int i = 0; 50 > i; ++i)
	{
		BackoffPolicy policy;

		for (int step = 0; 7 > step; ++step)
		{
			(void)policy.next_delay_ms();
		}
		const std::uint64_t delay = policy.next_delay_ms(); // ceiling 60 s now
		ASSERT_TRUE(proto::BACKOFF_MAX_MS / 2 <= delay && proto::BACKOFF_MAX_MS >= delay);
		seen.insert(delay);
	}
	ASSERT_TRUE(40U < seen.size()); // OpenSSL's numbers, not a constant
}
