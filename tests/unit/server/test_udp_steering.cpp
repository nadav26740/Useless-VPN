#include "test_main.hpp"
#include "vpn/server/udp_steering.hpp"

#include <array>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

using namespace vpn;
using server::SocketGroup;
using server::SocketKind;

namespace
{

constexpr TunConfig::Ip4 LOOPBACK{ 127, 0, 0, 1 };
constexpr int WAIT_MS = 2000;

sockaddr_in loopback(std::uint16_t port)
{
	sockaddr_in address = {};

	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return address;
}

/** @brief Sends a datagram whose worker byte is the given one. */
void send_to_worker(int fd, std::uint16_t port, std::uint8_t worker)
{
	const sockaddr_in address = loopback(port);
	const std::array<std::uint8_t, 8> datagram{ 0xAB, 0xCD, worker, 23 };

	ASSERT_EQ(static_cast<ssize_t>(datagram.size()),
	          ::sendto(fd, datagram.data(), datagram.size(), 0,
	                   reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
}

/** @brief Waits for a datagram on any socket of the group. @return Index of that socket. */
int receiving_socket(const SocketGroup& group)
{
	std::array<pollfd, 3> polls{};
	std::array<std::uint8_t, 64> buffer{};

	for (std::size_t i = 0; group.sockets.size() > i; ++i)
	{
		polls[i] = { group.sockets[i].get(), POLLIN, 0 };
	}
	ASSERT_EQ(1, ::poll(polls.data(), group.sockets.size(), WAIT_MS));
	for (std::size_t i = 0; group.sockets.size() > i; ++i)
	{
		if (0 != (polls[i].revents & POLLIN))
		{
			ASSERT_TRUE(0 < ::recv(polls[i].fd, buffer.data(), buffer.size(), 0));
			return static_cast<int>(i);
		}
	}
	return -1;
}

} // namespace

TEST(each_datagram_reaches_the_worker_in_its_session_id)
{
	SocketGroup group;
	std::string error;
	const UniqueFd sender(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));

	ASSERT_EQ(Err::ok,
	          server::open_socket_group(SocketKind::udp, LOOPBACK, 0, 3, group, error));
	ASSERT_EQ(3U, group.sockets.size());
	ASSERT_TRUE(0 != group.port);
	for (int round = 0; 3 > round; ++round)
	{
		for (const std::uint8_t worker : std::array<std::uint8_t, 3>{ 2, 0, 1 })
		{
			send_to_worker(sender.get(), group.port, worker);
			ASSERT_EQ(worker, receiving_socket(group));
		}
	}
	send_to_worker(sender.get(), group.port, 200); // no such worker: some socket still gets it
	ASSERT_TRUE(0 <= receiving_socket(group));
}

TEST(tcp_listeners_share_the_port)
{
	SocketGroup group;
	std::string error;
	const UniqueFd client(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));

	ASSERT_EQ(Err::ok,
	          server::open_socket_group(SocketKind::tcp, LOOPBACK, 0, 2, group, error));
	ASSERT_EQ(2U, group.sockets.size());
	const sockaddr_in address = loopback(group.port);
	ASSERT_EQ(0, ::connect(client.get(), reinterpret_cast<const sockaddr*>(&address),
	                       sizeof(address)));
}

TEST(bad_counts_and_taken_ports_fail)
{
	SocketGroup first;
	SocketGroup second;
	std::string error;

	ASSERT_EQ(Err::invalid, server::open_socket_group(SocketKind::udp, LOOPBACK, 0, 0, first, error));
	ASSERT_EQ(Err::invalid,
	          server::open_socket_group(SocketKind::udp, LOOPBACK, 0, 17, first, error));
	ASSERT_EQ(Err::ok, server::open_socket_group(SocketKind::udp, LOOPBACK, 0, 1, first, error));

	// A socket without SO_REUSEPORT keeps the group from taking its port.
	const UniqueFd plain(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	sockaddr_in address = loopback(0);
	socklen_t size = sizeof(address);
	ASSERT_EQ(0, ::bind(plain.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	ASSERT_EQ(0, ::getsockname(plain.get(), reinterpret_cast<sockaddr*>(&address), &size));
	ASSERT_EQ(Err::io, server::open_socket_group(SocketKind::udp, LOOPBACK, ntohs(address.sin_port),
	                                             2, second, error));
	ASSERT_TRUE(!error.empty());
	ASSERT_TRUE(second.sockets.empty());
}
