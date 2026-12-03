#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/keys.hpp"
#include "vpn/protocol.hpp"

#include <algorithm>
#include <numeric>
#include <string_view>

using namespace vpn;

namespace
{

constexpr std::uint64_t T0 = 50000;

/** @brief The bytes first, first + 1, first + 2, ... */
crypto::SecretKey sequence(std::uint8_t first)
{
	crypto::SecretKey out;

	std::iota(out.data(), out.data() + crypto::SecretKey::size(), first);
	return out;
}

struct Pair
{
	SessionKeys client{ Role::client };
	SessionKeys server{ Role::server };

	Pair()
	{
		ASSERT_EQ(Err::ok, client.install_initial(sequence(0)));
		ASSERT_EQ(Err::ok, server.install_initial(sequence(0)));
	}
};

SendKey next(SessionKeys& keys)
{
	SendKey out;

	ASSERT_EQ(Err::ok, keys.next_send(out));
	return out;
}

/** @brief True when a packet sealed with one key can be opened with the other. */
bool same_key(crypto::Aead& seal, crypto::Aead* open)
{
	std::vector<std::uint8_t> packet(40, 9);

	ASSERT_TRUE(nullptr != open);
	ASSERT_EQ(Err::ok, seal.seal(packet, {}, {}));
	return Err::ok == open->open(packet, {}, {});
}

std::unique_ptr<crypto::Aead> aead_from_hex(std::string_view hex)
{
	crypto::SecretKey key;

	std::ranges::copy(test::from_hex(hex), key.data());
	return crypto::Aead::create(key);
}

/** @brief Checks the send and receive keys of both sides. */
void check_keys(Pair& pair, std::uint8_t key_id, std::string_view c2s_hex, std::string_view s2c_hex)
{
	const auto c2s = aead_from_hex(c2s_hex);
	const auto s2c = aead_from_hex(s2c_hex);
	const SendKey client = next(pair.client);
	const SendKey server = next(pair.server);

	ASSERT_EQ(key_id, client.key_id);
	ASSERT_EQ(key_id, server.key_id);
	ASSERT_TRUE(same_key(*client.aead, c2s.get()));
	ASSERT_TRUE(same_key(*server.aead, s2c.get()));
	ASSERT_TRUE(same_key(*c2s, pair.server.receive_key(key_id, 0, T0)));
	ASSERT_TRUE(same_key(*s2c, pair.client.receive_key(key_id, 0, T0)));
	ASSERT_TRUE(!same_key(*c2s, pair.client.receive_key(key_id, 0, T0)));
}

bool accepts(SessionKeys& keys, std::uint8_t key_id, std::uint64_t now_ms)
{
	return nullptr != keys.receive_key(key_id, 1000, now_ms);
}

} // namespace

// The expected keys were computed with a separate Python implementation of SRD/docs/02 §4.5 and §7.
TEST(derivation_known_answers)
{
	Pair pair;

	check_keys(pair, 0, "99292396d10783a457e898845b913e78e00603cdfdefe0ac3690e55f4a059a32",
	           "03c9e3bfa2b11cf6bb916f5223151ad6e3e90015c8a37ebc7785867d6727291e");
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(0x40), 1));
	ASSERT_EQ(Err::ok, pair.server.rekey(sequence(0x40), 1));
	pair.server.packet_authenticated(1, 1, T0); // the server now sends with the new key too
	check_keys(pair, 1, "ae69771d3b9144d89891483db611b1e2025ec5f5efba4d676577ce7435f536cb",
	           "1344b18ac13e619b28055343a062882caa7c40c2af1d6318cb64cc114acf65f0");
}

TEST(initial_keys_install_only_once)
{
	SessionKeys keys(Role::client);
	SendKey send;

	ASSERT_EQ(Err::invalid, keys.next_send(send));
	ASSERT_EQ(Err::invalid, keys.rekey(sequence(1), 1));
	ASSERT_TRUE(nullptr == keys.receive_key(0, 0, T0));
	ASSERT_TRUE(!keys.needs_rekey());
	ASSERT_EQ(Err::ok, keys.install_initial(sequence(0)));
	ASSERT_EQ(0, next(keys).counter);
	ASSERT_EQ(Err::invalid, keys.install_initial(sequence(0)));
	ASSERT_EQ(Err::invalid, keys.install_initial(sequence(1)));
	ASSERT_EQ(1, next(keys).counter);
	ASSERT_EQ(Err::ok, keys.rekey(sequence(1), 1));
	ASSERT_EQ(Err::invalid, keys.install_initial(sequence(0)));
	ASSERT_EQ(1, keys.key_id());
}

TEST(counters_increment_per_side)
{
	Pair pair;

	for (std::uint64_t i = 0; 100 > i; ++i)
	{
		ASSERT_EQ(i, next(pair.client).counter);
	}
	ASSERT_EQ(0, next(pair.server).counter);
}

TEST(rekey_needs_the_next_key_id)
{
	Pair pair;

	ASSERT_EQ(Err::invalid, pair.client.rekey(sequence(1), 0));
	ASSERT_EQ(Err::invalid, pair.client.rekey(sequence(1), 2));
	ASSERT_TRUE(!pair.client.rekey_unconfirmed());
	ASSERT_EQ(0, pair.client.key_id());
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(1), 1));
	ASSERT_EQ(1, pair.client.key_id());
	ASSERT_TRUE(pair.client.rekey_unconfirmed());
}

TEST(server_switches_after_the_first_valid_packet)
{
	Pair pair;
	SessionKeys& server = pair.server;

	ASSERT_EQ(0, next(server).counter);
	ASSERT_EQ(Err::ok, server.rekey(sequence(1), 1));
	const SendKey before = next(server);

	ASSERT_EQ(0, before.key_id);
	ASSERT_EQ(1, before.counter);
	// Looking a key up proves nothing, and neither does a packet under the old key.
	ASSERT_TRUE(accepts(server, 1, T0));
	server.packet_authenticated(0, 1, T0);
	ASSERT_TRUE(server.rekey_unconfirmed());
	ASSERT_EQ(Err::busy, server.rekey(sequence(2), 2));
	ASSERT_EQ(1, server.key_id());
	ASSERT_EQ(0, next(server).key_id);

	server.packet_authenticated(1, 0, T0);
	ASSERT_TRUE(!server.rekey_unconfirmed());
	const SendKey after = next(server);

	ASSERT_EQ(1, after.key_id);
	ASSERT_EQ(0, after.counter);
	ASSERT_EQ(Err::ok, server.rekey(sequence(2), 2));
}

TEST(client_switches_at_once)
{
	Pair pair;

	ASSERT_EQ(0, next(pair.client).key_id);
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(1), 1));
	const SendKey after = next(pair.client);

	ASSERT_EQ(1, after.key_id);
	ASSERT_EQ(0, after.counter);
	// The server confirmed the first rekey by accepting the second one, so the client must follow.
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(2), 2));
	ASSERT_TRUE(accepts(pair.client, 1, T0));
	ASSERT_TRUE(!accepts(pair.client, 0, T0));
}

TEST(old_key_is_dropped_after_the_grace_time_on_both_sides)
{
	Pair pair;

	for (SessionKeys* const keys : { &pair.client, &pair.server })
	{
		ASSERT_EQ(Err::ok, keys->rekey(sequence(1), 1));
		// No packet under the new key yet: the old key stays, however long it takes.
		ASSERT_TRUE(accepts(*keys, 0, T0 * 100));
		ASSERT_TRUE(accepts(*keys, 1, T0 * 100));
		keys->packet_authenticated(1, 0, T0);
		keys->packet_authenticated(1, 1, T0 + 5000); // later packets don't extend the time
		ASSERT_TRUE(accepts(*keys, 0, T0 + proto::KEY_GRACE_MS - 1));
		ASSERT_TRUE(!accepts(*keys, 0, T0 + proto::KEY_GRACE_MS));
		ASSERT_TRUE(!accepts(*keys, 0, T0)); // really gone, not only hidden
		ASSERT_TRUE(accepts(*keys, 1, T0 * 100));
	}
}

TEST(expire_drops_the_old_key_without_traffic)
{
	Pair pair;

	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(1), 1));
	pair.client.packet_authenticated(1, 0, T0);
	pair.client.expire(T0 + proto::KEY_GRACE_MS);
	ASSERT_TRUE(!accepts(pair.client, 0, T0));
}

TEST(each_key_has_its_own_replay_window)
{
	Pair pair;

	pair.client.packet_authenticated(0, 7, T0);
	ASSERT_TRUE(nullptr == pair.client.receive_key(0, 7, T0));
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(1), 1));
	ASSERT_TRUE(nullptr != pair.client.receive_key(1, 7, T0));
	ASSERT_TRUE(nullptr == pair.client.receive_key(0, 7, T0));
	ASSERT_TRUE(nullptr == pair.client.receive_key(2, 7, T0));
}

TEST(received_counter_triggers_a_rekey)
{
	Pair pair;

	pair.client.packet_authenticated(0, proto::REKEY_COUNTER_THRESHOLD - 1, T0);
	ASSERT_TRUE(!pair.client.needs_rekey());
	pair.client.packet_authenticated(0, proto::REKEY_COUNTER_THRESHOLD, T0);
	ASSERT_TRUE(pair.client.needs_rekey());
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(1), 1));
	ASSERT_TRUE(!pair.client.needs_rekey());
}

TEST(key_id_wraps_around)
{
	Pair pair;

	for (unsigned int i = 1; 300 >= i; ++i)
	{
		const auto id = static_cast<std::uint8_t>(i);

		ASSERT_EQ(Err::ok, pair.client.rekey(sequence(id), id));
		ASSERT_EQ(Err::ok, pair.server.rekey(sequence(id), id));
		pair.server.packet_authenticated(id, 0, T0);
	}
	ASSERT_EQ(300 - 256, pair.client.key_id());
	ASSERT_TRUE(same_key(*next(pair.client).aead, pair.server.receive_key(300 - 256, 1, T0)));
}

#ifdef VPN_TEST_MODE
TEST(sent_counter_limits)
{
	Pair pair;
	SendKey send;

	pair.client.set_send_counter_for_test(proto::REKEY_COUNTER_THRESHOLD - 1);
	ASSERT_TRUE(!pair.client.needs_rekey());
	ASSERT_EQ(Err::ok, pair.client.next_send(send));
	ASSERT_TRUE(pair.client.needs_rekey());
	pair.client.set_send_counter_for_test(proto::COUNTER_HARD_LIMIT - 1);
	ASSERT_EQ(proto::COUNTER_HARD_LIMIT - 1, next(pair.client).counter);
	ASSERT_EQ(Err::closed, pair.client.next_send(send));
	ASSERT_EQ(Err::closed, pair.client.next_send(send));
	ASSERT_EQ(Err::ok, pair.client.rekey(sequence(1), 1));
	ASSERT_EQ(0, next(pair.client).counter);
}
#endif
