#include "test_main.hpp"
#include "vpn/server/rate_limiter.hpp"

using namespace vpn;

namespace
{

constexpr in_addr ALICE{ 1 };
constexpr in_addr BOB{ 2 };

} // namespace

TEST(the_sixth_handshake_in_ten_seconds_is_refused)
{
	server::RateLimiter limiter(5);

	for (int i = 0; 5 > i; ++i)
	{
		ASSERT_TRUE(limiter.allow(ALICE, 1000));
	}
	ASSERT_TRUE(!limiter.allow(ALICE, 10999));
	ASSERT_TRUE(limiter.allow(BOB, 10999));
}

TEST(the_window_slides)
{
	server::RateLimiter limiter(2);

	ASSERT_TRUE(limiter.allow(ALICE, 0));
	ASSERT_TRUE(limiter.allow(ALICE, 6000));
	ASSERT_TRUE(!limiter.allow(ALICE, 9999));
	ASSERT_TRUE(limiter.allow(ALICE, 10000));  // the first one is too old now
	ASSERT_TRUE(!limiter.allow(ALICE, 15999)); // the second one isn't yet
	ASSERT_TRUE(limiter.allow(ALICE, 16000));
}

TEST(old_addresses_are_forgotten)
{
	server::RateLimiter limiter(5);

	ASSERT_TRUE(limiter.allow(ALICE, 0));
	ASSERT_TRUE(limiter.allow(BOB, 5000));
	ASSERT_EQ(2U, limiter.size());
	ASSERT_TRUE(limiter.allow(BOB, 20000));
	ASSERT_EQ(1U, limiter.size());
}
