#include "test_main.hpp"
#include "vpn/crypto.hpp"
#include "vpn/framing.hpp"
#include "vpn/packet.hpp"
#include "vpn/protocol.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <numeric>

using namespace vpn;

namespace
{

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint64_t T0 = 1000;
constexpr std::size_t OVERHEAD = proto::HEADER_SIZE + proto::TAG_SIZE;

crypto::SecretKey secret(std::uint8_t value)
{
	crypto::SecretKey out;

	std::ranges::fill(out.span(), value);
	return out;
}

struct Side
{
	SessionKeys keys;
	PacketCodec codec{ keys };

	explicit Side(Role role) : keys(role)
	{
		ASSERT_EQ(Err::ok, keys.install_initial(secret(0x5A)));
	}
};

struct Pair
{
	Side client{ Role::client };
	Side server{ Role::server };
};

Bytes payload(std::size_t size = 100)
{
	Bytes out(size);

	std::iota(out.begin(), out.end(), std::uint8_t{ 1 });
	return out;
}

void load(PacketBuffer& buffer, const Bytes& bytes)
{
	buffer.reset();
	ASSERT_TRUE(nullptr != buffer.append(bytes.size()));
	std::ranges::copy(bytes, buffer.data().begin());
}

/** @brief Seals a payload and returns the packet's bytes. */
Bytes seal(Side& from, const Bytes& plain, PacketKind kind = PacketKind::tunnel)
{
	PacketBuffer buffer;

	load(buffer, plain);
	ASSERT_EQ(Err::ok, from.codec.seal(buffer, kind));
	return { buffer.data().begin(), buffer.data().end() };
}

/** @brief Opens a packet given as bytes. */
Err open(Side& to, const Bytes& packet, std::uint64_t now_ms = T0)
{
	PacketBuffer buffer;
	PacketKind kind{};

	load(buffer, packet);
	return to.codec.open(buffer, now_ms, kind);
}

/** @brief Sends one packet from one side to the other as a datagram and returns its key_id. */
std::uint8_t exchange(Side& from, Side& to, PacketKind kind, std::uint64_t now_ms = T0)
{
	const Bytes plain = payload();
	PacketBuffer buffer;
	PacketKind received{};
	std::uint32_t session_id = 0;

	load(buffer, plain);
	ASSERT_EQ(Err::ok, from.codec.seal(buffer, kind));
	ASSERT_EQ(plain.size() + OVERHEAD, buffer.data().size());
	const std::uint8_t key_id = buffer.data()[1];

	ASSERT_EQ(Err::ok, push_session_id(buffer, 77));
	ASSERT_EQ(Err::ok, pull_session_id(buffer, session_id));
	ASSERT_EQ(77, session_id);
	ASSERT_EQ(Err::ok, to.codec.open(buffer, now_ms, received));
	ASSERT_EQ(kind, received);
	ASSERT_BYTES_EQ(plain, buffer.data());
	return key_id;
}

/** @brief The client's first c2s key, derived here from SRD/docs/02 §4.5. */
std::unique_ptr<crypto::Aead> first_c2s()
{
	Bytes info(proto::LABEL_C2S.begin(), proto::LABEL_C2S.end());
	crypto::SecretKey key;

	info.push_back(0);
	ASSERT_EQ(Err::ok, crypto::hkdf_expand(secret(0x5A), info, key.span()));
	return crypto::Aead::create(key);
}

} // namespace

TEST(round_trip_in_both_directions)
{
	Pair pair;

	for (int i = 0; 3 > i; ++i)
	{
		ASSERT_EQ(0, exchange(pair.client, pair.server, PacketKind::tunnel));
		ASSERT_EQ(0, exchange(pair.server, pair.client, PacketKind::control));
	}
}

TEST(empty_and_largest_packets)
{
	Pair pair;

	ASSERT_EQ(Err::ok, open(pair.server, seal(pair.client, {})));
	ASSERT_EQ(Err::ok, open(pair.server, seal(pair.client, payload(proto::MAX_MTU))));
}

TEST(a_side_cannot_open_its_own_packets)
{
	Pair pair;

	ASSERT_EQ(Err::crypto, open(pair.client, seal(pair.client, payload())));
	ASSERT_EQ(Err::crypto, open(pair.server, seal(pair.server, payload())));
}

TEST(wire_format)
{
	Pair pair;
	const auto aead = first_c2s();
	const Bytes plain = payload();
	const Bytes header{ 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0x02 };
	const crypto::Nonce nonce{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02 };
	Bytes sealed = plain;

	sealed.resize(plain.size() + proto::TAG_SIZE);
	ASSERT_EQ(Err::ok, aead->seal(sealed, header, nonce));
	seal(pair.client, plain);
	seal(pair.client, plain);
	const Bytes packet = seal(pair.client, plain);

	ASSERT_BYTES_EQ(header, std::span(packet).first(proto::HEADER_SIZE));
	ASSERT_BYTES_EQ(sealed, std::span(packet).subspan(proto::HEADER_SIZE));
	const Bytes control = seal(pair.client, plain, PacketKind::control);

	ASSERT_EQ(0x00, control[0]);
}

TEST(counter_is_big_endian_in_header_and_nonce)
{
	Pair pair;
	const auto aead = first_c2s();
	const crypto::Nonce nonce{ 0, 0, 0, 0, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };
	Bytes packet{ 0x01, 0x00, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };
	const Bytes header = packet;

	packet.resize(OVERHEAD + 20);
	ASSERT_EQ(Err::ok, aead->seal(std::span(packet).subspan(proto::HEADER_SIZE), header, nonce));
	ASSERT_EQ(Err::ok, open(pair.server, packet));
	ASSERT_TRUE(pair.server.keys.needs_rekey());
}

TEST(reserved_flags_are_rejected_even_when_authentic)
{
	Pair pair;
	const auto aead = first_c2s();

	for (unsigned int bit = 1; 8 > bit; ++bit)
	{
		Bytes packet(OVERHEAD + 20);

		packet[0] = static_cast<std::uint8_t>((1U << bit) | 1U);
		packet[9] = static_cast<std::uint8_t>(bit);
		crypto::Nonce nonce{};

		nonce[11] = packet[9];
		const Bytes header(packet.begin(), packet.begin() + proto::HEADER_SIZE);

		ASSERT_EQ(Err::ok,
		          aead->seal(std::span(packet).subspan(proto::HEADER_SIZE), header, nonce));
		ASSERT_EQ(Err::protocol, open(pair.server, packet));
	}
}

TEST(every_changed_byte_is_rejected_and_the_window_unchanged)
{
	Pair pair;
	const Bytes packet = seal(pair.client, payload(32));

	for (std::size_t i = 0; packet.size() > i; ++i)
	{
		Bytes changed = packet;

		changed[i] ^= 0x01;
		const Err err = open(pair.server, changed);

		ASSERT_EQ((1 == i) ? Err::invalid : Err::crypto, err); // byte 1 is the key_id
	}
	ASSERT_EQ(Err::ok, open(pair.server, packet));
	ASSERT_EQ(Err::invalid, open(pair.server, packet));
}

TEST(a_forged_high_counter_does_not_move_the_window)
{
	Pair pair;
	const Bytes packet = seal(pair.client, payload());
	Bytes forged = packet;

	std::fill_n(forged.begin() + 2, 8, std::uint8_t{ 0xFF });
	ASSERT_EQ(Err::crypto, open(pair.server, forged));
	ASSERT_TRUE(!pair.server.keys.needs_rekey());
	ASSERT_EQ(Err::ok, open(pair.server, packet));
}

TEST(a_forged_packet_does_not_confirm_a_rekey)
{
	Pair pair;

	ASSERT_EQ(Err::ok, pair.client.keys.rekey(secret(2), 1));
	ASSERT_EQ(Err::ok, pair.server.keys.rekey(secret(2), 1));
	Bytes packet = seal(pair.client, payload());

	packet.back() ^= 1;
	ASSERT_EQ(Err::crypto, open(pair.server, packet));
	ASSERT_TRUE(pair.server.keys.rekey_unconfirmed());
}

TEST(short_packets_are_rejected)
{
	Pair pair;

	ASSERT_EQ(Err::protocol, open(pair.server, {}));
	ASSERT_EQ(Err::protocol, open(pair.server, Bytes(OVERHEAD - 1)));
	ASSERT_EQ(Err::crypto, open(pair.server, Bytes(OVERHEAD)));
}

TEST(seal_needs_room_and_uses_no_counter_without_it)
{
	Pair pair;
	PacketBuffer no_headroom(64, proto::HEADER_SIZE - 1);
	PacketBuffer no_tailroom(64, 16);
	SendKey key;

	ASSERT_EQ(Err::invalid, pair.client.codec.seal(no_headroom, PacketKind::tunnel));
	ASSERT_TRUE(nullptr != no_tailroom.append(64 - 16 - proto::TAG_SIZE + 1));
	ASSERT_EQ(Err::invalid, pair.client.codec.seal(no_tailroom, PacketKind::tunnel));
	ASSERT_EQ(Err::ok, pair.client.keys.next_send(key));
	ASSERT_EQ(0, key.counter);
}

// The whole rekey of SRD/docs/02 §7, with the packets of both sides.
TEST(rekey_in_both_directions)
{
	Pair pair;
	Side& client = pair.client;
	Side& server = pair.server;
	const Bytes late_c2s = seal(client, payload());
	const Bytes late_s2c = seal(server, payload());
	const Bytes too_late_c2s = seal(client, payload());
	const Bytes too_late_s2c = seal(server, payload());

	crypto::SecretKey client_secret;
	crypto::SecretKey server_secret;
	crypto::SecretKey client_shared;
	crypto::SecretKey server_shared;
	crypto::PublicKey client_pub{};
	crypto::PublicKey server_pub{};

	ASSERT_EQ(Err::ok, crypto::x25519_keypair(client_secret, client_pub));
	ASSERT_EQ(Err::ok, crypto::x25519_keypair(server_secret, server_pub));
	ASSERT_EQ(Err::ok, crypto::x25519_shared(client_secret, server_pub, client_shared));
	ASSERT_EQ(Err::ok, crypto::x25519_shared(server_secret, client_pub, server_shared));

	// The server has the new keys, but the client doesn't: both still use the old ones.
	ASSERT_EQ(Err::ok, server.keys.rekey(server_shared, 1));
	ASSERT_EQ(0, exchange(server, client, PacketKind::tunnel));
	ASSERT_EQ(0, exchange(client, server, PacketKind::tunnel));

	// The client switches. The server follows after the first packet, and that confirms the client.
	ASSERT_EQ(Err::ok, client.keys.rekey(client_shared, 1));
	ASSERT_EQ(0, exchange(server, client, PacketKind::tunnel));
	ASSERT_EQ(1, exchange(client, server, PacketKind::control));
	ASSERT_TRUE(!server.keys.rekey_unconfirmed());
	ASSERT_TRUE(client.keys.rekey_unconfirmed());
	ASSERT_EQ(1, exchange(server, client, PacketKind::control));
	ASSERT_TRUE(!client.keys.rekey_unconfirmed());

	// Packets that were sent under the old key are accepted during the grace time only.
	ASSERT_EQ(Err::ok, open(server, late_c2s, T0 + proto::KEY_GRACE_MS - 1));
	ASSERT_EQ(Err::ok, open(client, late_s2c, T0 + proto::KEY_GRACE_MS - 1));
	ASSERT_EQ(Err::invalid, open(server, too_late_c2s, T0 + proto::KEY_GRACE_MS));
	ASSERT_EQ(Err::invalid, open(client, too_late_s2c, T0 + proto::KEY_GRACE_MS));
	ASSERT_EQ(1, exchange(client, server, PacketKind::tunnel, T0 + proto::KEY_GRACE_MS));
	ASSERT_EQ(1, exchange(server, client, PacketKind::tunnel, T0 + proto::KEY_GRACE_MS));
}

#ifdef VPN_TEST_MODE
TEST(sealing_stops_at_the_counter_limit)
{
	Pair pair;
	PacketBuffer buffer;

	pair.client.keys.set_send_counter_for_test(proto::COUNTER_HARD_LIMIT);
	load(buffer, payload());
	ASSERT_EQ(Err::closed, pair.client.codec.seal(buffer, PacketKind::tunnel));
}
#endif

// Run by hand with a Release build: VPN_BENCH=1 build/tests/test_common_packet
TEST(benchmark)
{
	constexpr std::uint64_t PACKETS = 2'000'000;

	if (nullptr == std::getenv("VPN_BENCH"))
	{
		SKIP("set VPN_BENCH=1 to run it");
	}
	Pair pair;
	BufferPool pool(proto::IO_BATCH);
	const auto start = std::chrono::steady_clock::now();

	for (std::uint64_t i = 0; PACKETS > i; ++i)
	{
		const BufferPtr buffer = pool.acquire();
		PacketKind kind{};

		ASSERT_TRUE(nullptr != buffer->append(proto::DEFAULT_MTU));
		ASSERT_EQ(Err::ok, pair.client.codec.seal(*buffer, PacketKind::tunnel));
		ASSERT_EQ(Err::ok, pair.server.codec.open(*buffer, T0, kind));
	}
	const std::chrono::duration<double> seconds = std::chrono::steady_clock::now() - start;

	std::cerr << "  " << static_cast<double>(PACKETS) / seconds.count()
	          << " packets/s, sealed and opened\n";
}
