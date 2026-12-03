#include "test_main.hpp"
#include "vpn/replay.hpp"

using namespace vpn;

namespace
{

/** @brief Check, then update: what the codec does with an authentic packet. */
bool accept(ReplayWindow& window, std::uint64_t counter)
{
	if (!window.check(counter))
	{
		return false;
	}
	window.update(counter);
	return true;
}

} // namespace

TEST(in_order)
{
	ReplayWindow window;

	for (std::uint64_t counter = 0; 5000 > counter; ++counter)
	{
		ASSERT_TRUE(accept(window, counter));
		ASSERT_TRUE(!accept(window, counter));
		ASSERT_EQ(counter, window.highest());
	}
}

TEST(duplicate_rejected)
{
	ReplayWindow window;

	ASSERT_TRUE(accept(window, 0));
	ASSERT_TRUE(!accept(window, 0));
	ASSERT_TRUE(accept(window, 1));
	ASSERT_TRUE(accept(window, 100));
	ASSERT_TRUE(!accept(window, 100));
	ASSERT_TRUE(!accept(window, 1));
}

TEST(out_of_order_within_window)
{
	ReplayWindow window;

	ASSERT_TRUE(accept(window, 3000));
	ASSERT_TRUE(accept(window, 2999));
	ASSERT_TRUE(accept(window, 3000 - 2047));
	ASSERT_TRUE(!accept(window, 3000 - 2047));
	ASSERT_TRUE(accept(window, 2001));
	ASSERT_TRUE(accept(window, 3001));
	ASSERT_TRUE(!accept(window, 2999));
}

TEST(counter_zero_can_arrive_late)
{
	ReplayWindow window;

	ASSERT_TRUE(accept(window, 5));
	ASSERT_TRUE(accept(window, 0));
	ASSERT_TRUE(!accept(window, 0));
}

TEST(too_old_rejected)
{
	ReplayWindow window;

	ASSERT_TRUE(accept(window, 3000));
	ASSERT_TRUE(!window.check(3000 - 2048));
	ASSERT_TRUE(!window.check(0));
	window.update(0); // ignored: its bit now belongs to 2048
	ASSERT_TRUE(window.check(2048));
	ASSERT_EQ(3000, window.highest());
}

TEST(large_jump_clears_window)
{
	ReplayWindow window;

	for (std::uint64_t counter = 0; 2048 > counter; ++counter)
	{
		ASSERT_TRUE(accept(window, counter));
	}
	ASSERT_TRUE(accept(window, 1000000));
	for (std::uint64_t counter = 1000000 - 2047; 1000000 > counter; ++counter)
	{
		ASSERT_TRUE(window.check(counter));
	}
	ASSERT_TRUE(!window.check(1000000));
	ASSERT_TRUE(!window.check(2047));
	ASSERT_TRUE(accept(window, UINT64_MAX - 1));
	ASSERT_TRUE(accept(window, UINT64_MAX));
	ASSERT_TRUE(!accept(window, UINT64_MAX));
}

TEST(partial_slide_clears_stale_bits)
{
	ReplayWindow window;

	ASSERT_TRUE(accept(window, 10));
	ASSERT_TRUE(accept(window, 11));
	ASSERT_TRUE(accept(window, 12));
	ASSERT_TRUE(accept(window, 12 + 2047)); // one less than the jump that clears everything
	ASSERT_TRUE(!window.check(11));
	ASSERT_TRUE(!window.check(12));
	ASSERT_TRUE(accept(window, 10 + 2048)); // shares its bit with 10
	ASSERT_TRUE(accept(window, 13));
}

TEST(check_changes_nothing)
{
	ReplayWindow window;

	ASSERT_TRUE(accept(window, 5));
	ASSERT_TRUE(window.check(6));
	ASSERT_TRUE(window.check(9000));
	ASSERT_TRUE(window.check(4));
	ASSERT_TRUE(accept(window, 6));
	ASSERT_TRUE(accept(window, 4));
}
