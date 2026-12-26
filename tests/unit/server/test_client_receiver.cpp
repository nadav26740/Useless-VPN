#include "unit/server/data_path_fixture.hpp"

using namespace vpn;
using namespace vpn::test;

namespace
{

/** @brief Sends a datagram to the worker. */
void send_udp(int fd, const sockaddr_in& to, const Bytes& datagram)
{
	ASSERT_EQ(static_cast<ssize_t>(datagram.size()),
	          ::sendto(fd, datagram.data(), datagram.size(), 0,
	                   reinterpret_cast<const sockaddr*>(&to), sizeof(to)));
}

/** A client with its own UDP socket. */
struct UdpClient
{
	TestClient client;
	sockaddr_in address{};
	UniqueFd fd = udp_socket(address);

	UdpClient(std::uint8_t slot, std::uint8_t secret) : client(slot, secret)
	{
	}
};

} // namespace

TEST(udp_packets_reach_vpns0_and_switch_the_session_to_udp)
{
	DataPath path;
	UdpClient alice(5, 1);
	const Bytes packet = ipv4(alice.client.session.tun_ip, INTERNET, 7);

	path.add(alice.client);
	send_udp(alice.fd.get(), path.server_address, alice.client.datagram(packet, PacketKind::tunnel));
	path.spin();
	ASSERT_TRUE(packet == receive(path.internet.get()));
	ASSERT_TRUE(server::Transport::udp == alice.client.session.transport);
	ASSERT_EQ(ntohs(alice.address.sin_port), ntohs(alice.client.session.udp_peer.sin_port));
	ASSERT_EQ(1U, alice.client.session.counters.rx_packets);
	ASSERT_TRUE(0 != alice.client.session.last_valid_ms || 0 == uv_now(path.loop.get()));
}

TEST(spoofed_sources_are_dropped)
{
	DataPath path;
	UdpClient alice(5, 1);

	path.add(alice.client);
	send_udp(alice.fd.get(), path.server_address,
	         alice.client.datagram(ipv4({ 10, 8, 0, 6 }, INTERNET), PacketKind::tunnel));
	send_udp(alice.fd.get(), path.server_address,
	         alice.client.datagram(Bytes{ 1, 2, 3 }, PacketKind::tunnel));
	path.spin();
	ASSERT_TRUE(receive(path.internet.get(), 50).empty());
	ASSERT_EQ(2U, alice.client.session.counters.dropped);
	ASSERT_EQ(0U, alice.client.session.counters.rx_packets);
}

TEST(bad_datagrams_are_dropped_silently)
{
	DataPath path;
	UdpClient alice(5, 1);
	UdpClient mallory(5, 2); // same slot and session_id, other keys
	const Bytes packet = ipv4(alice.client.session.tun_ip, INTERNET);
	Bytes wrong_id = alice.client.datagram(packet, PacketKind::tunnel);

	path.add(alice.client);
	wrong_id[1] ^= 1;
	send_udp(alice.fd.get(), path.server_address, wrong_id);
	send_udp(mallory.fd.get(), path.server_address,
	         mallory.client.datagram(packet, PacketKind::tunnel));
	send_udp(alice.fd.get(), path.server_address, Bytes{ 0, 0 });
	path.spin();
	ASSERT_EQ(3U, path.receiver.dropped());
	ASSERT_TRUE(receive(path.internet.get(), 50).empty());
	ASSERT_EQ(0U, alice.client.session.udp_peer.sin_port); // a forgery doesn't move the session
}

TEST(nothing_is_taken_over_udp_before_udp_register)
{
	DataPath path;
	UdpClient alice(5, 1);
	Bytes probe;

	ASSERT_EQ(Err::ok, ctrl::encode({ 1, ctrl::UdpProbe{ 5 } }, probe));
	alice.client.session.udp_allowed = false;
	path.add(alice.client);
	send_udp(alice.fd.get(), path.server_address, alice.client.datagram(probe, PacketKind::control));
	path.spin();
	ASSERT_TRUE(path.udp_control.empty());
	ASSERT_EQ(1U, path.receiver.dropped());

	alice.client.session.udp_allowed = true;
	send_udp(alice.fd.get(), path.server_address, alice.client.datagram(probe, PacketKind::control));
	path.spin();
	ASSERT_EQ(1U, path.udp_control.size());
	ASSERT_EQ(5U, std::get<ctrl::UdpProbe>(path.udp_control[0].body).nonce);
	ASSERT_TRUE(server::Transport::tcp == alice.client.session.transport); // a probe isn't data
}

TEST(tcp_only_messages_over_udp_are_dropped)
{
	DataPath path;
	UdpClient alice(5, 1);
	Bytes heartbeat;

	ASSERT_EQ(Err::ok, ctrl::encode({ 1, ctrl::Heartbeat{} }, heartbeat));
	path.add(alice.client);
	send_udp(alice.fd.get(), path.server_address,
	         alice.client.datagram(heartbeat, PacketKind::control));
	path.spin();
	ASSERT_TRUE(path.udp_control.empty());
	ASSERT_EQ(1U, path.receiver.dropped());
}

TEST(tcp_data_reaches_vpns0_and_switches_the_session_to_tcp)
{
	DataPath path;
	TestClient alice(5, 1);
	const Bytes packet = ipv4(alice.session.tun_ip, INTERNET, 3);

	alice.session.transport = server::Transport::udp;
	path.add(alice);
	path.receiver.on_tcp_data(alice.session, packet);
	ASSERT_TRUE(packet == receive(path.internet.get()));
	ASSERT_TRUE(server::Transport::tcp == alice.session.transport);
}

TEST(clients_reach_each_other_only_when_allowed)
{
	for (const bool allowed : { false, true })
	{
		DataPath path(allowed);
		TestClient alice(5, 1);
		UdpClient bob(6, 2);
		PacketKind kind = PacketKind::control;
		const Bytes packet = ipv4(alice.session.tun_ip, bob.client.session.tun_ip, 8);

		bob.client.session.transport = server::Transport::udp;
		bob.client.session.udp_peer = bob.address;
		path.add(alice);
		path.add(bob.client);
		path.receiver.on_tcp_data(alice.session, packet);
		const Bytes got = bob.client.open(receive(bob.fd.get(), allowed ? WAIT_MS : 50), kind);
		ASSERT_EQ(allowed, packet == got);
		ASSERT_EQ(allowed ? 0U : 1U, alice.session.counters.dropped);
		ASSERT_TRUE(receive(path.internet.get(), 10).empty()); // never through the kernel
	}
}

TEST(ipv6_sources_are_checked_too)
{
	DataPath path;
	TestClient alice(5, 1);
	std::array<std::uint8_t, 16> own{ 0xFD, 0, 0, 8 };
	std::array<std::uint8_t, 16> far{ 0x20, 0x01, 0x0D, 0xB8 };

	own.back() = 5;
	path.add(alice);
	path.receiver.on_tcp_data(alice.session, ipv6(own, far)); // no IPv6 address yet
	ASSERT_EQ(1U, alice.session.counters.dropped);

	alice.session.tun_ip6 = TunIp6{ own, 64 };
	path.receiver.on_tcp_data(alice.session, ipv6(own, far));
	ASSERT_TRUE(ipv6(own, far) == receive(path.internet.get()));
}

TEST(packets_that_a_full_vpns0_refuses_are_counted)
{
	DataPath path;
	TestClient alice(5, 1);
	const Bytes packet = ipv4(alice.session.tun_ip, INTERNET);
	const Bytes filler(1000, 0);

	path.add(alice);
	while (0 < ::send(path.tun.get(), filler.data(), filler.size(), MSG_NOSIGNAL))
	{
	}
	path.receiver.on_tcp_data(alice.session, packet);
	ASSERT_EQ(1U, path.receiver.tun_dropped());
	ASSERT_EQ(1U, path.receiver.dropped());
	ASSERT_TRUE(path.fatal.empty());
}
