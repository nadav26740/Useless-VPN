#include "unit/server/data_path_fixture.hpp"

using namespace vpn;
using namespace vpn::test;

namespace
{

constexpr std::array<std::uint8_t, 16> SUBNET6{ 0xFD, 0, 0, 8 };

std::array<std::uint8_t, 16> ip6(std::uint8_t last)
{
	std::array<std::uint8_t, 16> out = SUBNET6;

	out.back() = last;
	return out;
}

} // namespace

TEST(destinations_map_to_slots)
{
	const server::VpnNetwork network{ SUBNET, SUBNET6 };
	const server::VpnNetwork without_ipv6{ SUBNET, std::nullopt };

	ASSERT_EQ(23, server::destination_slot(ipv4(INTERNET, { 10, 8, 0, 23 }), network).value_or(0));
	ASSERT_EQ(23, server::destination_slot(ipv6(ip6(1), ip6(23)), network).value_or(0));
	ASSERT_TRUE(!server::destination_slot(ipv4(INTERNET, { 10, 8, 0, 1 }), network)); // the server
	ASSERT_TRUE(!server::destination_slot(ipv4(INTERNET, { 10, 8, 0, 255 }), network));
	ASSERT_TRUE(!server::destination_slot(ipv4(INTERNET, { 10, 8, 1, 23 }), network));
	ASSERT_TRUE(!server::destination_slot(ipv4(INTERNET, INTERNET), network));
	ASSERT_TRUE(!server::destination_slot(ipv6(ip6(1), ip6(23)), without_ipv6));

	auto far = ip6(23);
	far[9] = 1; // inside the /64, but not a client address
	ASSERT_TRUE(!server::destination_slot(ipv6(ip6(1), far), network));
	ASSERT_TRUE(!server::destination_slot(Bytes{ 0x45, 0, 0 }, network));
	ASSERT_TRUE(!server::destination_slot(Bytes{}, network));
}

TEST(packets_from_vpns0_reach_their_client_over_udp)
{
	DataPath path;
	TestClient alice(5, 1);
	sockaddr_in address{};
	const UniqueFd alice_udp = udp_socket(address);
	PacketKind kind = PacketKind::control;

	alice.session.transport = server::Transport::udp;
	alice.session.udp_peer = address;
	path.add(alice);
	path.from_internet(ipv4(INTERNET, alice.session.tun_ip, 9));
	path.spin();
	const Bytes plain = alice.open(receive(alice_udp.get()), kind);
	ASSERT_TRUE(ipv4(INTERNET, alice.session.tun_ip, 9) == plain);
	ASSERT_TRUE(PacketKind::tunnel == kind);
	ASSERT_EQ(0U, path.router.dropped());
}

TEST(packets_for_other_workers_are_handed_over)
{
	DataPath path;
	TestClient bob(6, 2);

	path.add(bob, 1);
	path.from_internet(ipv4(INTERNET, bob.session.tun_ip, 3));
	path.spin();
	ASSERT_EQ(1U, path.handed_over.size());
	ASSERT_EQ(1, path.handed_over[0].first);
	ASSERT_TRUE(ipv4(INTERNET, bob.session.tun_ip, 3) == path.handed_over[0].second);
}

TEST(packets_without_a_session_are_dropped)
{
	DataPath path;

	path.from_internet(ipv4(INTERNET, { 10, 8, 0, 9 }));
	path.from_internet(ipv4(INTERNET, INTERNET));
	path.spin();
	ASSERT_EQ(2U, path.router.dropped());
	ASSERT_TRUE(path.handed_over.empty());
	ASSERT_EQ(128U, path.pool.available());
}

TEST(handed_over_packets_are_sent_but_never_handed_on)
{
	DataPath path;
	TestClient alice(5, 1);
	sockaddr_in address{};
	const UniqueFd alice_udp = udp_socket(address);
	PacketKind kind = PacketKind::control;

	alice.session.transport = server::Transport::udp;
	alice.session.udp_peer = address;
	path.add(alice);
	ASSERT_TRUE(path.router.deliver_handover(ipv4(INTERNET, alice.session.tun_ip, 4)));
	ASSERT_TRUE(ipv4(INTERNET, alice.session.tun_ip, 4) ==
	            alice.open(receive(alice_udp.get()), kind));

	path.table[5] = nullptr; // alice moved to another worker meanwhile
	ASSERT_TRUE(!path.router.deliver_handover(ipv4(INTERNET, alice.session.tun_ip, 4)));
	ASSERT_TRUE(path.handed_over.empty());
}

TEST(an_empty_read_is_not_fatal)
{
	DataPath path;

	path.internet.reset(); // reads return 0 now. A real TUN never does, but it isn't an error
	path.spin();
	ASSERT_TRUE(path.fatal.empty());
}
