/**
 * @file test_tun_offload.cpp
 * @brief The worker's data path on a vpns0 queue with offloads (virtio-net headers). The fake
 *        vpns0 carries the header like the kernel does, one message per read or write.
 */
#include "tcp_util.hpp"
#include "unit/server/data_path_fixture.hpp"
#include "vpn/offload.hpp"

#include <sys/eventfd.h>

using namespace vpn;
using namespace vpn::test;
using offload::VnetHeader;
using offload::VNET_HEADER_SIZE;

namespace
{

constexpr std::uint8_t SLOT = 2; // tcp::segment() comes from 10.8.0.2

/** @return The segment as the internet sends it to the client: swapped addresses, same checksums. */
Bytes to_client(Bytes packet)
{
	std::swap_ranges(packet.begin() + 12, packet.begin() + 16, packet.begin() + 16);
	return packet;
}

/** @brief Writes a packet into the fake vpns0 after a virtio-net header. */
void from_kernel(DataPath& path, const VnetHeader& header, const Bytes& packet)
{
	Bytes message(VNET_HEADER_SIZE);

	header.write(std::span(message).first<VNET_HEADER_SIZE>());
	message.insert(message.end(), packet.begin(), packet.end());
	path.from_internet(message);
}

/** @return One message from the fake vpns0, however big. */
Bytes to_kernel(DataPath& path, int wait_ms = WAIT_MS)
{
	Bytes message(offload::MAX_SUPER_READ + VNET_HEADER_SIZE);
	pollfd wait{ path.internet.get(), POLLIN, 0 };

	if (1 != ::poll(&wait, 1, wait_ms))
	{
		return {};
	}
	const ssize_t size = ::recv(path.internet.get(), message.data(), message.size(), 0);
	message.resize((0 < size) ? static_cast<std::size_t>(size) : 0);
	return message;
}

/** A client reached over UDP. */
struct UdpPeer
{
	TestClient client{ SLOT, 1 };
	sockaddr_in address{};
	UniqueFd fd = udp_socket(address);

	explicit UdpPeer(DataPath& path)
	{
		client.session.transport = server::Transport::udp;
		client.session.udp_peer = address;
		path.add(client);
	}

	/** @return The next packet the worker sent it, opened. */
	Bytes next()
	{
		PacketKind kind = PacketKind::control;

		return client.open(receive(fd.get()), kind);
	}

	void send(DataPath& path, const Bytes& packet)
	{
		const Bytes datagram = client.datagram(packet, PacketKind::tunnel);

		ASSERT_EQ(static_cast<ssize_t>(datagram.size()),
		          ::sendto(fd.get(), datagram.data(), datagram.size(), 0,
		                   reinterpret_cast<const sockaddr*>(&path.server_address),
		                   sizeof(path.server_address)));
	}
};

std::vector<Bytes> run(std::size_t count, std::size_t last_payload)
{
	std::vector<Bytes> segments;

	for (std::size_t i = 0; count > i; ++i)
	{
		segments.push_back(tcp::segment({ .sequence = static_cast<std::uint32_t>(1000 + i * 1000),
		                                  .id = static_cast<std::uint16_t>(7 + i),
		                                  .payload = (count == i + 1) ? last_payload : 1000U,
		                                  .fill = static_cast<std::uint8_t>(i * 1000) }));
	}
	return segments;
}

/** @return The segments a joined write splits into, as the kernel would make them. */
std::vector<Bytes> split(const Bytes& message)
{
	offload::GsoSplitter splitter;
	std::vector<Bytes> out;
	std::array<std::uint8_t, 2048> room{};
	const Bytes packet(message.begin() + VNET_HEADER_SIZE, message.end());

	ASSERT_EQ(Err::ok, splitter.start(VnetHeader::read(std::span(message).first<VNET_HEADER_SIZE>()),
	                                  packet));
	for (std::size_t size = 0; 0 != (size = splitter.next(room));)
	{
		out.emplace_back(room.begin(), room.begin() + static_cast<std::ptrdiff_t>(size));
	}
	return out;
}

} // namespace

TEST(a_super_packet_from_vpns0_reaches_the_client_as_segments)
{
	DataPath path(false, true);
	UdpPeer alice(path);
	const Bytes super = to_client(tcp::segment({ .payload = 2500 }));

	from_kernel(path, { 0, VnetHeader::GSO_TCPV4, 52, 1000, 20, 16 }, super);
	path.spin();
	for (const Bytes& expected : run(3, 500))
	{
		ASSERT_TRUE(to_client(expected) == alice.next());
	}
	ASSERT_EQ(3U, alice.client.session.counters.tx_packets);
	ASSERT_EQ(0U, path.router.dropped());
	ASSERT_TRUE(path.fatal.empty());
}

TEST(a_checksum_the_kernel_left_is_completed)
{
	DataPath path(false, true);
	UdpPeer alice(path);
	const Bytes right = to_client(tcp::segment({ .payload = 300 }));
	Bytes partial = right;

	bytes::put(partial.data() + 20 + 16, tcp::slow_fold(tcp::slow_pseudo(partial, false, partial.size() - 20)));
	from_kernel(path, { VnetHeader::NEEDS_CSUM, VnetHeader::GSO_NONE, 0, 0, 20, 16 }, partial);
	path.spin();
	ASSERT_TRUE(right == alice.next());
}

TEST(offloads_the_worker_never_asked_for_are_dropped)
{
	DataPath path(false, true);
	UdpPeer alice(path);

	from_kernel(path, { 0, 3 /* UFO */, 28, 1000, 20, 6 }, to_client(udp::datagram({ .payload = 2500 })));
	from_kernel(path, { VnetHeader::NEEDS_CSUM, VnetHeader::GSO_NONE, 0, 0, 2000, 16 },
	            to_client(tcp::segment({})));
	path.spin();
	ASSERT_TRUE(receive(alice.fd.get(), 50).empty());
	ASSERT_EQ(2U, path.router.dropped());
	ASSERT_TRUE(path.fatal.empty());
}

TEST(consecutive_client_segments_reach_vpns0_in_one_write)
{
	DataPath path(false, true);
	UdpPeer alice(path);
	const std::vector<Bytes> segments = run(4, 600);

	for (const Bytes& segment : segments)
	{
		alice.send(path, segment);
	}
	path.spin();
	const Bytes message = to_kernel(path);
	const VnetHeader header = VnetHeader::read(std::span(message).first<VNET_HEADER_SIZE>());
	ASSERT_EQ(VnetHeader::GSO_TCPV4, header.gso_type);
	ASSERT_EQ(1000U, header.gso_size);
	ASSERT_TRUE(segments == split(message));
	ASSERT_TRUE(to_kernel(path, 20).empty()); // nothing else
	ASSERT_EQ(4U, alice.client.session.counters.rx_packets);
	ASSERT_TRUE(path.receiver.coalescing());
}

TEST(other_packets_reach_vpns0_after_an_empty_header)
{
	DataPath path(false, true);
	UdpPeer alice(path);
	const Bytes packet = ipv4(alice.client.session.tun_ip, INTERNET, 7);
	Bytes expected(VNET_HEADER_SIZE, 0);

	expected.insert(expected.end(), packet.begin(), packet.end());
	alice.send(path, packet);
	path.spin();
	ASSERT_TRUE(expected == to_kernel(path));
}

TEST(tcp_frames_are_joined_until_flush_tun)
{
	DataPath path(false, true);
	TestClient alice(SLOT, 1);
	const std::vector<Bytes> segments = run(2, 1000);

	path.add(alice);
	path.receiver.on_tcp_data(alice.session, segments[0]);
	path.receiver.on_tcp_data(alice.session, segments[1]);
	ASSERT_TRUE(to_kernel(path, 20).empty());
	path.receiver.flush_tun();
	ASSERT_TRUE(segments == split(to_kernel(path)));
}

TEST(a_refused_joined_packet_is_written_in_segments_and_joining_stops)
{
	DataPath path(false, true);
	TestClient alice(SLOT, 1);
	// An eventfd refuses every write that isn't 8 bytes with EINVAL, as a kernel without the
	// offload would refuse the joined packet.
	const UniqueFd refusing(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));

	path.receiver.stop();
	ASSERT_EQ(Err::ok, path.receiver.start(
	                       path.loop, path.server_udp.get(), refusing.get(),
	                       [](server::DataSession&, const ctrl::Message&) {},
	                       [&](const char* why) { path.fatal.emplace_back(why); }, true));
	path.add(alice);
	for (const Bytes& segment : run(3, 1000))
	{
		path.receiver.on_tcp_data(alice.session, segment);
	}
	path.receiver.flush_tun();
	ASSERT_TRUE(!path.receiver.coalescing());
	ASSERT_TRUE(path.fatal.empty()); // the segments it refused too were dropped, not fatal
}

TEST(a_wakeup_routes_about_io_batch_segments_however_big_the_reads)
{
	DataPath path(false, true);
	UdpPeer alice(path);
	const Bytes super = to_client(tcp::segment({ .payload = 40 * 100 }));

	for (int i = 0; 3 > i; ++i)
	{
		from_kernel(path, { 0, VnetHeader::GSO_TCPV4, 52, 100, 20, 16 }, super);
	}
	// One turn of the loop is one wakeup: two reads make 80 segments, past IO_BATCH (64).
	(void)uv_run(path.loop.get(), UV_RUN_NOWAIT);
	std::size_t first = 0;
	while (!receive(alice.fd.get(), 20).empty())
	{
		++first;
	}
	ASSERT_EQ(80U, first);
	path.spin();
	std::size_t rest = 0;
	while (!receive(alice.fd.get(), 20).empty())
	{
		++rest;
	}
	ASSERT_EQ(40U, rest);
	ASSERT_EQ(0U, path.router.dropped());
}

TEST(a_udp_super_packet_from_vpns0_reaches_the_client_as_datagrams)
{
	DataPath path(false, true);
	UdpPeer alice(path);

	from_kernel(path, { 0, VnetHeader::GSO_UDP_L4, 28, 1000, 20, 6 },
	            to_client(udp::datagram({ .payload = 2500 })));
	path.spin();
	for (std::size_t i = 0; 3 > i; ++i)
	{
		ASSERT_TRUE(to_client(udp::datagram({ .id = static_cast<std::uint16_t>(7 + i),
		                                      .payload = (2 == i) ? 500U : 1000U,
		                                      .fill = static_cast<std::uint8_t>(i * 1000) })) ==
		            alice.next());
	}
	ASSERT_EQ(0U, path.router.dropped());
}

TEST(tcp_and_udp_joined_in_one_burst_keep_their_order)
{
	DataPath path(false, true);
	TestClient alice(SLOT, 1);
	const std::vector<Bytes> segments = run(2, 1000);
	const std::vector<Bytes> datagrams{ udp::datagram({ .payload = 64 }),
		                                udp::datagram({ .id = 8, .payload = 64, .fill = 9 }) };

	path.add(alice);
	for (const Bytes& packet : { datagrams[0], datagrams[1], segments[0], segments[1] })
	{
		path.receiver.on_tcp_data(alice.session, packet);
	}
	path.receiver.flush_tun();
	ASSERT_TRUE(datagrams == split(to_kernel(path)));
	ASSERT_TRUE(segments == split(to_kernel(path)));
	ASSERT_TRUE(to_kernel(path, 20).empty());
}

TEST(a_refused_udp_packet_stops_only_udp_joining)
{
	DataPath path(false, true);
	TestClient alice(SLOT, 1);
	const UniqueFd refusing(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)); // EINVAL, see above

	path.receiver.stop();
	ASSERT_EQ(Err::ok, path.receiver.start(
	                       path.loop, path.server_udp.get(), refusing.get(),
	                       [](server::DataSession&, const ctrl::Message&) {},
	                       [&](const char* why) { path.fatal.emplace_back(why); }, true));
	path.add(alice);
	for (std::uint16_t id = 7; 10 > id; ++id)
	{
		path.receiver.on_tcp_data(alice.session, udp::datagram({ .id = id }));
	}
	path.receiver.flush_tun();
	ASSERT_TRUE(path.receiver.coalescing()); // TCP still is
	ASSERT_TRUE(path.fatal.empty());
}
