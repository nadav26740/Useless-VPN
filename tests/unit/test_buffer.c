#include "test_main.h"
#include "vpn/buffer.h"
#include "vpn/error.h"

TEST(exhaustion_returns_null)
{
	buffer_pool_t* pool = BUF_CreatePool(3, 128, 16);
	packet_buffer_t* a = NULL;
	packet_buffer_t* b = NULL;
	packet_buffer_t* c = NULL;

	ASSERT_TRUE(NULL != pool);
	ASSERT_EQ_INT(3, BUF_Available(pool));
	a = BUF_Acquire(pool);
	b = BUF_Acquire(pool);
	c = BUF_Acquire(pool);
	ASSERT_TRUE(NULL != a && NULL != b && NULL != c);
	ASSERT_TRUE(a != b && b != c && a != c);
	ASSERT_EQ_INT(0, BUF_Available(pool));
	ASSERT_TRUE(NULL == BUF_Acquire(pool));
	BUF_Release(pool, a);
	BUF_Release(pool, b);
	BUF_Release(pool, c);
	ASSERT_EQ_INT(3, BUF_Available(pool));
	BUF_DestroyPool(pool);
}

TEST(release_then_acquire_reuses)
{
	buffer_pool_t* pool = BUF_CreatePool(2, 64, 8);
	packet_buffer_t* a = NULL;
	packet_buffer_t* again = NULL;

	ASSERT_TRUE(NULL != pool);
	a = BUF_Acquire(pool);
	ASSERT_TRUE(NULL != BUF_Put(a, 10));
	ASSERT_TRUE(NULL != BUF_Push(a, 4));
	BUF_Release(pool, a);
	again = BUF_Acquire(pool);
	ASSERT_TRUE(a == again);
	ASSERT_EQ_INT(0, again->len);
	ASSERT_EQ_INT(8, BUF_Headroom(again));
	BUF_Release(pool, again);
	BUF_DestroyPool(pool);
}

TEST(double_release_is_ignored)
{
	buffer_pool_t* pool = BUF_CreatePool(2, 64, 8);
	packet_buffer_t* a = NULL;
	packet_buffer_t foreign;
	uint8_t mem[32];

	ASSERT_TRUE(NULL != pool);
	a = BUF_Acquire(pool);
	BUF_Release(pool, a);
	BUF_Release(pool, a);
	ASSERT_EQ_INT(2, BUF_Available(pool));
	ASSERT_EQ_INT(VPN_OK, BUF_Init(&foreign, mem, sizeof(mem), 0));
	BUF_Release(pool, &foreign);
	ASSERT_EQ_INT(2, BUF_Available(pool));
	ASSERT_TRUE(NULL != BUF_Acquire(pool));
	ASSERT_TRUE(NULL != BUF_Acquire(pool));
	ASSERT_TRUE(NULL == BUF_Acquire(pool));
	BUF_DestroyPool(pool);
}

TEST(headroom_respected)
{
	buffer_pool_t* pool = BUF_CreatePool(1, 64, 16);
	packet_buffer_t* b = NULL;
	uint8_t* data = NULL;
	uint8_t* front = NULL;

	ASSERT_TRUE(NULL != pool);
	b = BUF_Acquire(pool);
	ASSERT_EQ_INT(16, BUF_Headroom(b));
	ASSERT_EQ_INT(48, BUF_Tailroom(b));
	data = BUF_Put(b, 20);
	ASSERT_TRUE(data == b->base + 16);
	memset(data, 0xAB, 20);
	front = BUF_Push(b, 10);
	ASSERT_TRUE(front == b->base + 6);
	ASSERT_EQ_INT(30, b->len);
	ASSERT_TRUE(NULL == BUF_Push(b, 7));
	ASSERT_TRUE(NULL != BUF_Push(b, 6));
	ASSERT_EQ_INT(0, BUF_Headroom(b));
	ASSERT_TRUE(NULL == BUF_Push(b, 1));
	ASSERT_TRUE(NULL != BUF_Pull(b, 16));
	ASSERT_TRUE(BUF_Data(b) == data);
	ASSERT_TRUE(0xAB == BUF_Data(b)[19]);
	ASSERT_TRUE(NULL == BUF_Put(b, 29));
	ASSERT_TRUE(NULL != BUF_Put(b, 28));
	ASSERT_EQ_INT(0, BUF_Tailroom(b));
	ASSERT_EQ_INT(VPN_OK, BUF_Trim(b, 5));
	ASSERT_EQ_INT(VPN_EINVAL, BUF_Trim(b, 6));
	ASSERT_TRUE(NULL == BUF_Pull(b, 6));
	BUF_Release(pool, b);
	BUF_DestroyPool(pool);
}

TEST(invalid_create)
{
	ASSERT_TRUE(NULL == BUF_CreatePool(0, 64, 0));
	ASSERT_TRUE(NULL == BUF_CreatePool(4, 16, 16));
	ASSERT_TRUE(NULL == BUF_Acquire(NULL));
	ASSERT_EQ_INT(0, BUF_Available(NULL));
}
