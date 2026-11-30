#include "test_main.h"
#include "vpn/replay.h"

/* Check, then update: the order the codec uses after a successful AEAD check. */
static bool accept(replay_window_t* w, uint64_t c)
{
	if (!REPLAY_Check(w, c))
	{
		return false;
	}
	REPLAY_Update(w, c);
	return true;
}

TEST(in_order)
{
	replay_window_t* w = REPLAY_Create();
	uint64_t c = 0;

	ASSERT_TRUE(NULL != w);
	for (c = 0; 5000 > c; ++c)
	{
		ASSERT_TRUE(accept(w, c));
	}
	REPLAY_Destroy(w);
}

TEST(duplicate_rejected)
{
	replay_window_t* w = REPLAY_Create();

	ASSERT_TRUE(accept(w, 0));
	ASSERT_TRUE(!accept(w, 0));
	ASSERT_TRUE(accept(w, 1));
	ASSERT_TRUE(accept(w, 100));
	ASSERT_TRUE(!accept(w, 100));
	ASSERT_TRUE(!accept(w, 1));
	REPLAY_Destroy(w);
}

TEST(out_of_order_within_window)
{
	replay_window_t* w = REPLAY_Create();

	ASSERT_TRUE(accept(w, 3000));
	ASSERT_TRUE(accept(w, 2999));
	ASSERT_TRUE(accept(w, 953)); /* 3000 - 2047 */
	ASSERT_TRUE(!accept(w, 953));
	ASSERT_TRUE(accept(w, 2001));
	ASSERT_TRUE(accept(w, 3001));
	ASSERT_TRUE(!accept(w, 2999));
	REPLAY_Destroy(w);
}

TEST(too_old_rejected)
{
	replay_window_t* w = REPLAY_Create();

	ASSERT_TRUE(accept(w, 3000));
	ASSERT_TRUE(!REPLAY_Check(w, 952)); /* 3000 - 2048 */
	ASSERT_TRUE(!REPLAY_Check(w, 0));
	REPLAY_Update(w, 0); /* ignored */
	ASSERT_TRUE(REPLAY_Check(w, 2000));
	REPLAY_Destroy(w);
}

TEST(large_jump_clears_window)
{
	replay_window_t* w = REPLAY_Create();
	uint64_t c = 0;

	for (c = 0; 2048 > c; ++c)
	{
		ASSERT_TRUE(accept(w, c));
	}
	ASSERT_TRUE(accept(w, 1000000));
	/* bits that were set for 0..2047 must not leak into the new window position */
	for (c = 1000000 - 2047; 1000000 > c; ++c)
	{
		ASSERT_TRUE(REPLAY_Check(w, c));
	}
	ASSERT_TRUE(!REPLAY_Check(w, 1000000));
	ASSERT_TRUE(!REPLAY_Check(w, 2047));
	ASSERT_TRUE(accept(w, UINT64_MAX - 1));
	ASSERT_TRUE(accept(w, UINT64_MAX));
	ASSERT_TRUE(!accept(w, UINT64_MAX));
	REPLAY_Destroy(w);
}

TEST(partial_slide_clears_stale_bits)
{
	replay_window_t* w = REPLAY_Create();

	ASSERT_TRUE(accept(w, 10));
	ASSERT_TRUE(accept(w, 11));
	/* 10 + 2048 maps to the same bit as 10, which must be cleared when sliding */
	ASSERT_TRUE(accept(w, 2058));
	ASSERT_TRUE(!REPLAY_Check(w, 10));
	ASSERT_TRUE(REPLAY_Check(w, 2059));
	ASSERT_TRUE(accept(w, 2059)); /* same bit as 11 */
	ASSERT_TRUE(REPLAY_Check(w, 2050));
	REPLAY_Destroy(w);
}

TEST(update_only_on_success)
{
	replay_window_t* w = REPLAY_Create();

	ASSERT_TRUE(accept(w, 5));
	/* a packet that passes the check but fails AEAD must not be recorded */
	ASSERT_TRUE(REPLAY_Check(w, 6));
	ASSERT_TRUE(REPLAY_Check(w, 6));
	ASSERT_TRUE(REPLAY_Check(w, 9000));
	ASSERT_TRUE(REPLAY_Check(w, 4));
	ASSERT_TRUE(accept(w, 6));
	ASSERT_TRUE(accept(w, 4));
	REPLAY_Destroy(w);
}

TEST(reset)
{
	replay_window_t* w = REPLAY_Create();

	ASSERT_TRUE(accept(w, 7));
	REPLAY_Reset(w);
	ASSERT_TRUE(accept(w, 7));
	ASSERT_TRUE(accept(w, 0));
	ASSERT_TRUE(!REPLAY_Check(NULL, 1));
	REPLAY_Destroy(w);
}
