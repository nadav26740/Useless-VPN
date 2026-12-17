/**
 * @file test_udp_io.cpp
 * @brief UdpSender and UdpReceiver on real loopback sockets, with and without UDP GSO and GRO.
 *        No root needed.
 */
#include "test_main.hpp"
#include "vpn/os/udp_io.hpp"
#include "vpn/protocol.hpp"
#include "vpn/unique_fd.hpp"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <vector>

using namespace vpn;
using namespace vpn::os;

namespace
{

using Bytes = std::vector<std::uint8_t>;

UniqueFd bound(sockaddr_in& address)
{
	UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	socklen_t size = sizeof(address);
	const int buffer = 4 * 1024 * 1024;

	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	EXPECT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	EXPECT_EQ(0, ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size));
	(void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
	return fd;
}

Bytes datagram(std::size_t size, std::uint8_t tag)
{
	Bytes out(size);

	for (std::size_t i = 0; size > i; ++i)
	{
		out[i] = static_cast<std::uint8_t>(tag + i);
	}
	return out;
}

/** Two sockets on loopback and what one receives from the other. */
struct Link
{
	sockaddr_in from_address{};
	sockaddr_in to_address{};
	UniqueFd from = bound(from_address);
	UniqueFd to = bound(to_address);
	BufferPool pool{ 512 };
	std::vector<Bytes> received;
	std::vector<std::uint16_t> source_ports;

	/** @brief Sends the datagrams to `to`. @return How many were dropped. */
	std::size_t send(UdpSender& sender, const std::vector<Bytes>& datagrams)
	{
		std::vector<OutDatagram> out;

		for (const Bytes& bytes : datagrams)
		{
			out.push_back({ bytes, &to_address });
		}
		return sender.send(from.get(), out);
	}

	/** @brief Receives until @p count datagrams came or nothing more comes. */
	void receive(bool gro, std::size_t count)
	{
		UdpReceiver receiver(pool, gro,
		                     [this](BufferPtr buffer, const sockaddr_in& source)
		                     {
			                     received.emplace_back(buffer->data().begin(), buffer->data().end());
			                     source_ports.push_back(ntohs(source.sin_port));
			                     return true;
		                     });
		pollfd wait{ to.get(), POLLIN, 0 };

		while (count > received.size() && 1 == ::poll(&wait, 1, 200))
		{
			(void)receiver.read_burst(to.get());
		}
		ASSERT_EQ(0U, receiver.dropped());
	}
};

/** @return A flow's datagrams: @p count of @p size bytes, then one shorter one. */
std::vector<Bytes> flow(std::size_t count, std::size_t size)
{
	std::vector<Bytes> out;

	for (std::size_t i = 0; count > i; ++i)
	{
		out.push_back(datagram(size, static_cast<std::uint8_t>(i)));
	}
	out.push_back(datagram(size / 3, 0xEE));
	return out;
}

} // namespace

TEST(gso_runs_arrive_as_the_same_datagrams_with_and_without_gro)
{
	for (const bool gro : { false, true })
	{
		Link link;
		UdpSender sender(true);
		const std::vector<Bytes> sent = flow(40, 1400);

		ASSERT_TRUE(udp_gso_supported(link.from.get()));
		ASSERT_TRUE(!gro || enable_udp_gro(link.to.get()));
		ASSERT_EQ(0U, link.send(sender, sent));
		ASSERT_TRUE(sender.gso());
		link.receive(gro, sent.size());
		ASSERT_TRUE(sent == link.received);
		for (const std::uint16_t port : link.source_ports)
		{
			ASSERT_EQ(ntohs(link.from_address.sin_port), port);
		}
	}
}

TEST(mixed_sizes_and_peers_keep_their_order)
{
	Link link;
	sockaddr_in other_address{};
	const UniqueFd other = bound(other_address);
	UdpSender sender(true);
	std::vector<Bytes> sent;
	std::vector<OutDatagram> out;

	ASSERT_TRUE(enable_udp_gro(link.to.get()));
	// Sizes that start new runs: bigger after smaller, a peer in between, an empty datagram.
	for (const std::size_t size : { 100U, 100U, 100U, 300U, 300U, 50U, 300U, 300U, 0U, 300U })
	{
		sent.push_back(datagram(size, static_cast<std::uint8_t>(sent.size())));
	}
	const Bytes elsewhere = datagram(100, 0x77);
	for (std::size_t i = 0; sent.size() > i; ++i)
	{
		out.push_back({ sent[i], &link.to_address });
		if (4 == i)
		{
			out.push_back({ elsewhere, &other_address });
		}
	}
	ASSERT_EQ(0U, sender.send(link.from.get(), out));
	link.receive(true, sent.size() - 1); // GRO drops the empty datagram's slot
	std::vector<Bytes> expected = sent;
	std::erase_if(expected, [](const Bytes& b) { return b.empty(); });
	std::erase_if(link.received, [](const Bytes& b) { return b.empty(); });
	ASSERT_TRUE(expected == link.received);

	Bytes got(200);
	ASSERT_EQ(100, ::recv(other.get(), got.data(), got.size(), 0));
	got.resize(100);
	ASSERT_TRUE(elsewhere == got);
}

TEST(a_refused_gso_run_goes_one_by_one_and_gso_stops)
{
	Link link;
	UdpSender sender(true);
	const std::vector<Bytes> sent = flow(10, 500);
	const int no_check = 1;

	// The kernel refuses GSO without UDP checksums (EINVAL), as it would on a route without it.
	ASSERT_EQ(0, ::setsockopt(link.from.get(), SOL_SOCKET, SO_NO_CHECK, &no_check, sizeof(no_check)));
	ASSERT_EQ(0U, link.send(sender, sent));
	ASSERT_TRUE(!sender.gso());
	link.receive(false, sent.size());
	ASSERT_TRUE(sent == link.received);
}

TEST(more_than_a_batch_is_sent_in_chunks)
{
	Link link;
	UdpSender sender(true);
	const std::vector<Bytes> sent = flow(proto::IO_BATCH * 2 + 5, 200);

	ASSERT_TRUE(enable_udp_gro(link.to.get()));
	ASSERT_EQ(0U, link.send(sender, sent));
	link.receive(true, sent.size());
	ASSERT_TRUE(sent == link.received);
}

TEST(socket_buffers_are_enlarged_or_reported_small)
{
	const auto size_of = [](int fd, int option)
	{
		int size = 0;
		socklen_t length = sizeof(size);

		EXPECT_EQ(0, ::getsockopt(fd, SOL_SOCKET, option, &size, &length));
		return size;
	};
	const UniqueFd small(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	const UniqueFd big(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	const int before = size_of(big.get(), SO_RCVBUF);

	// A size every kernel grants, with or without CAP_NET_ADMIN.
	ASSERT_TRUE(set_udp_buffers(small.get(), 4096));

	// The full size depends on CAP_NET_ADMIN and net.core.*mem_max: the result must say which.
	const bool granted = set_udp_buffers(big.get(), UDP_SOCKET_BUFFER);
	const int send = size_of(big.get(), SO_SNDBUF);
	const int receive = size_of(big.get(), SO_RCVBUF);

	ASSERT_EQ(UDP_SOCKET_BUFFER <= send && UDP_SOCKET_BUFFER <= receive, granted);
	ASSERT_TRUE(before <= receive);
}
