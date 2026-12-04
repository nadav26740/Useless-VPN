#include "test_main.hpp"
#include "vpn/server/address_pool.hpp"

#include <vector>

using namespace vpn;
using server::AddressPool;

namespace
{

constexpr std::uint64_t LEASE_MS = 300000;

crypto::PublicKey key(std::uint8_t id)
{
	crypto::PublicKey out{};

	out[0] = id;
	return out;
}

server::AuthorizedClient pinned(std::uint8_t id, std::uint8_t slot)
{
	return { "user", key(id), TunConfig::Ip4{ 10, 8, 0, slot } };
}

int claim(AddressPool& pool, std::uint8_t id, std::uint64_t now_ms)
{
	return pool.claim(key(id), now_ms).value_or(0);
}

} // namespace

TEST(slots_become_addresses)
{
	const std::array<std::uint8_t, 16> subnet6{ 0xFD, 0x00, 0x00, 0x08 };
	const TunIp6 ip6 = server::client_ip6(subnet6, 23);

	ASSERT_TRUE((TunConfig::Ip4{ 10, 8, 0, 23 } == server::client_ip({ 10, 8, 0, 0 }, 23)));
	ASSERT_EQ(0xFD, ip6.ip[0]);
	ASSERT_EQ(0x17, ip6.ip[15]);
	ASSERT_EQ(64, ip6.prefix_len);
}

TEST(order_is_pin_then_lease_then_lowest_free)
{
	AddressPool pool(LEASE_MS);

	pool.set_pins(std::vector{ pinned(1, 20) });
	ASSERT_EQ(20, claim(pool, 1, 0));
	ASSERT_EQ(2, claim(pool, 2, 0));
	ASSERT_EQ(3, claim(pool, 3, 0));
	pool.release(2, 1000);
	pool.release(3, 1000);
	ASSERT_EQ(3, claim(pool, 3, 2000)); // its lease, although 2 is lower
	ASSERT_EQ(4, claim(pool, 4, 2000)); // 2 is leased to key 2
}

TEST(leases_expire)
{
	AddressPool pool(LEASE_MS);

	ASSERT_EQ(2, claim(pool, 1, 0));
	pool.release(2, 1000);
	ASSERT_EQ(3, claim(pool, 2, 1000 + LEASE_MS - 1));
	ASSERT_EQ(2, claim(pool, 3, 1000 + LEASE_MS));
}

TEST(a_new_pin_beats_an_old_lease)
{
	AddressPool pool(LEASE_MS);

	ASSERT_EQ(2, claim(pool, 1, 0));
	pool.release(2, 0);
	pool.set_pins(std::vector{ pinned(9, 2) });
	ASSERT_EQ(3, claim(pool, 1, 1));
	ASSERT_EQ(2, claim(pool, 9, 1));
}

TEST(pinned_addresses_are_never_given_to_others)
{
	AddressPool pool(LEASE_MS);
	int count = 0;

	pool.set_pins(std::vector{ pinned(1, 100) });
	while (true)
	{
		const int slot = claim(pool, 2, 0);

		if (0 == slot)
		{
			break;
		}
		ASSERT_TRUE(100 != slot && 2 <= slot && 254 >= slot);
		++count;
	}
	ASSERT_EQ(252, count); // 2 to 254 without the pinned one
	ASSERT_EQ(100, claim(pool, 1, 0));
}
