#include "test_main.hpp"
#include "vpn/server/session_registry.hpp"

#include <thread>
#include <vector>

using namespace vpn;
using server::Claim;
using server::SessionRegistry;

namespace
{

crypto::PublicKey key(std::uint8_t id)
{
	crypto::PublicKey out{};

	out[0] = id;
	return out;
}

Claim claim(SessionRegistry& registry, std::uint8_t id, std::uint8_t worker)
{
	Claim out;

	ASSERT_EQ(Err::ok, registry.claim(key(id), worker, 0, out));
	return out;
}

} // namespace

TEST(a_claim_gives_a_slot_and_its_owner)
{
	SessionRegistry registry({});
	const Claim first = claim(registry, 1, 3);

	ASSERT_EQ(2, first.place.slot);
	ASSERT_EQ(2, server::slot_of(first.session_id));
	ASSERT_EQ(3U, (first.session_id >> 8) & 0xFFU);
	ASSERT_TRUE(!first.replaced);
	ASSERT_EQ(3, registry.owners().get(2));
	ASSERT_TRUE(first.place == registry.find(key(1)));
	ASSERT_TRUE(!registry.find(key(2)));
}

TEST(the_same_key_takes_over_its_slot_on_another_worker)
{
	SessionRegistry registry({});
	const Claim old = claim(registry, 1, 0);
	const Claim fresh = claim(registry, 1, 2);

	ASSERT_EQ(old.place.slot, fresh.place.slot);
	ASSERT_TRUE(old.place.generation != fresh.place.generation);
	ASSERT_TRUE(old.place == fresh.replaced);
	ASSERT_EQ(1U, registry.session_count());

	registry.release(old.place.slot, old.place.generation, 0); // too late, must change nothing
	ASSERT_EQ(2, registry.owners().get(fresh.place.slot));
	ASSERT_TRUE(fresh.place == registry.find(key(1)));

	registry.release(fresh.place.slot, fresh.place.generation, 0);
	ASSERT_EQ(server::NO_WORKER, registry.owners().get(fresh.place.slot));
	ASSERT_EQ(0U, registry.session_count());
}

TEST(max_clients_is_enforced)
{
	SessionRegistry registry({ .max_clients = 2 });
	Claim out;

	claim(registry, 1, 0);
	ASSERT_TRUE(nullptr != registry.begin_handshake({ 1 }, 0));
	claim(registry, 2, 0);
	ASSERT_TRUE(nullptr == registry.begin_handshake({ 1 }, 0));
	ASSERT_EQ(Err::busy, registry.claim(key(3), 0, 0, out));
	ASSERT_EQ(2U, registry.session_count());
	claim(registry, 2, 1); // a takeover needs no free place
}

TEST(handshakes_in_progress_are_limited)
{
	SessionRegistry registry({ .handshakes_in_progress = 1 });
	auto ticket = registry.begin_handshake({ 1 }, 0);

	ASSERT_TRUE(nullptr != ticket);
	ASSERT_TRUE(nullptr == registry.begin_handshake({ 2 }, 0));
	ticket.reset();
	ASSERT_EQ(0U, registry.handshake_count());
	ASSERT_TRUE(nullptr != registry.begin_handshake({ 2 }, 0));
}

TEST(handshakes_per_address_are_limited)
{
	SessionRegistry registry({ .handshakes_per_ip = 1 });

	ASSERT_TRUE(nullptr != registry.begin_handshake({ 1 }, 0));
	ASSERT_TRUE(nullptr == registry.begin_handshake({ 1 }, 0));
	ASSERT_TRUE(nullptr != registry.begin_handshake({ 2 }, 0));
}

TEST(workers_can_use_it_at_the_same_time)
{
	SessionRegistry registry({});
	std::vector<std::jthread> workers;

	for (std::uint8_t worker = 0; 4 > worker; ++worker)
	{
		workers.emplace_back(
		    [&registry, worker]
		    {
			    for (std::uint8_t i = 0; 200 > i; ++i)
			    {
				    Claim out;

				    EXPECT_EQ(Err::ok, registry.claim(key(i % 20), worker, 0, out));
				    registry.release(out.place.slot, out.place.generation, 0);
			    }
		    });
	}
	workers.clear();
	ASSERT_EQ(0U, registry.session_count());
}
