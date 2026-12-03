#include "test_main.hpp"
#include "vpn/buffer.hpp"

#include <stdexcept>

using namespace vpn;

TEST(exhaustion_returns_null)
{
	BufferPool pool(3, 128, 16);
	const auto a = pool.acquire();
	const auto b = pool.acquire();
	auto c = pool.acquire();

	ASSERT_TRUE(nullptr != a && nullptr != b && nullptr != c);
	ASSERT_TRUE(a != b && b != c && a != c);
	ASSERT_EQ(0, pool.available());
	ASSERT_TRUE(nullptr == pool.acquire());
	c.reset();
	ASSERT_EQ(1, pool.available());
	ASSERT_TRUE(nullptr != pool.acquire());
}

TEST(buffers_return_by_themselves_and_are_reused_empty)
{
	BufferPool pool(2, 64, 8);
	const PacketBuffer* first = nullptr;

	{
		const auto buffer = pool.acquire();

		first = buffer.get();
		ASSERT_TRUE(nullptr != buffer->append(10));
		ASSERT_TRUE(nullptr != buffer->prepend(4));
		ASSERT_EQ(1, pool.available());
	}
	ASSERT_EQ(2, pool.available());
	const auto again = pool.acquire();

	ASSERT_TRUE(first == again.get());
	ASSERT_TRUE(again->data().empty());
	ASSERT_EQ(8, again->headroom());
}

TEST(a_moved_pointer_returns_its_buffer_once)
{
	BufferPool pool(2);
	BufferPtr kept;

	{
		auto buffer = pool.acquire();
		kept = std::move(buffer);
	}
	ASSERT_EQ(1, pool.available());
	kept.reset();
	ASSERT_EQ(2, pool.available());
}

TEST(headroom_and_tailroom_are_respected)
{
	PacketBuffer buffer(64, 16);

	ASSERT_EQ(16, buffer.headroom());
	ASSERT_EQ(48, buffer.tailroom().size());
	const std::uint8_t* const data = buffer.append(20);

	buffer.data()[19] = 0xAB;
	ASSERT_TRUE(data - 10 == buffer.prepend(10));
	ASSERT_EQ(30, buffer.data().size());
	ASSERT_TRUE(nullptr == buffer.prepend(7));
	ASSERT_TRUE(nullptr != buffer.prepend(6));
	ASSERT_EQ(0, buffer.headroom());
	ASSERT_TRUE(nullptr == buffer.prepend(1));
	ASSERT_TRUE(buffer.trim(16, 0));
	ASSERT_TRUE(data == buffer.data().data());
	ASSERT_EQ(0xAB, buffer.data()[19]);
	ASSERT_TRUE(nullptr == buffer.append(29));
	ASSERT_TRUE(nullptr != buffer.append(28));
	ASSERT_TRUE(buffer.tailroom().empty());
}

TEST(trim_needs_enough_data)
{
	PacketBuffer buffer(64, 16);

	ASSERT_TRUE(nullptr != buffer.append(10));
	ASSERT_TRUE(!buffer.trim(11, 0));
	ASSERT_TRUE(!buffer.trim(0, 11));
	ASSERT_TRUE(!buffer.trim(6, 5));
	ASSERT_TRUE(!buffer.trim(1, SIZE_MAX));
	ASSERT_EQ(10, buffer.data().size());
	ASSERT_TRUE(buffer.trim(6, 4));
	ASSERT_TRUE(buffer.data().empty());
	buffer.reset();
	ASSERT_EQ(16, buffer.headroom());
}

TEST(too_much_headroom_throws)
{
	bool thrown = false;

	try
	{
		const PacketBuffer buffer(16, 17);
	}
	catch (const std::invalid_argument&)
	{
		thrown = true;
	}
	ASSERT_TRUE(thrown);
}
