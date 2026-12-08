/**
 * @file data_path_fixture.hpp
 * @brief One worker's data path with a fake vpns0 (a SOCK_SEQPACKET pair) and real UDP sockets.
 */
#ifndef VPN_TESTS_DATA_PATH_FIXTURE_HPP
#define VPN_TESTS_DATA_PATH_FIXTURE_HPP

#include "test_main.hpp"
#include "vpn/framing.hpp"
#include "vpn/server/client_receiver.hpp"
#include "vpn/server/server_sender.hpp"
#include "vpn/server/tun_router.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <array>
#include <memory>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace vpn::test
{

using Bytes = std::vector<std::uint8_t>;

inline constexpr int WAIT_MS = 2000;
inline constexpr TunConfig::Ip4 SUBNET{ 10, 8, 0, 0 };
inline constexpr TunConfig::Ip4 INTERNET{ 93, 184, 216, 34 };

/** @brief A minimal IPv4 packet: the header fields that routing reads, and a payload. */
inline Bytes ipv4(TunConfig::Ip4 source, TunConfig::Ip4 destination, std::uint8_t mark = 0)
{
	Bytes packet(28, 0);

	packet[0] = 0x45;
	packet[3] = 28;
	std::ranges::copy(source, packet.begin() + 12);
	std::ranges::copy(destination, packet.begin() + 16);
	packet.back() = mark;
	return packet;
}

/** @brief A minimal IPv6 packet. */
inline Bytes ipv6(const std::array<std::uint8_t, 16>& source,
                  const std::array<std::uint8_t, 16>& destination)
{
	Bytes packet(48, 0);

	packet[0] = 0x60;
	std::ranges::copy(source, packet.begin() + 8);
	std::ranges::copy(destination, packet.begin() + 24);
	return packet;
}

/** @brief A UDP socket on 127.0.0.1 with a free port. */
inline UniqueFd udp_socket(sockaddr_in& address)
{
	UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	socklen_t size = sizeof(address);

	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	EXPECT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	EXPECT_EQ(0, ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size));
	return fd;
}

/** @brief Waits for one packet or datagram. @return It, or nothing after WAIT_MS. */
inline Bytes receive(int fd, int wait_ms = WAIT_MS)
{
	Bytes bytes(4096);
	pollfd wait{ fd, POLLIN, 0 };

	if (1 != ::poll(&wait, 1, wait_ms))
	{
		return {};
	}
	const ssize_t size = ::recv(fd, bytes.data(), bytes.size(), 0);
	bytes.resize((0 < size) ? static_cast<std::size_t>(size) : 0);
	return bytes;
}

/** A client: its session on the server and its own keys. */
struct TestClient
{
	server::DataSession session;
	SessionKeys keys{ Role::client };
	PacketCodec codec{ keys };

	TestClient(std::uint8_t slot, std::uint8_t secret_byte)
	{
		crypto::SecretKey secret;

		std::ranges::fill(secret.span(), secret_byte);
		EXPECT_EQ(Err::ok, session.keys.install_initial(secret));
		EXPECT_EQ(Err::ok, keys.install_initial(secret));
		session.session_id = server::make_session_id(0x4242, 0, slot);
		session.tun_ip = SUBNET;
		session.tun_ip.back() = slot;
		session.udp_allowed = true;
	}

	/** @brief Seals a datagram from this client. */
	Bytes datagram(const Bytes& plain, PacketKind kind)
	{
		PacketBuffer buffer;

		std::ranges::copy(plain, buffer.append(plain.size()));
		EXPECT_EQ(Err::ok, codec.seal(buffer, kind));
		EXPECT_EQ(Err::ok, push_session_id(buffer, session.session_id));
		return { buffer.data().begin(), buffer.data().end() };
	}

	/** @brief Opens a datagram for this client. @return The plaintext, or nothing. */
	Bytes open(const Bytes& datagram, PacketKind& kind)
	{
		PacketBuffer buffer;
		std::uint32_t id = 0;

		std::ranges::copy(datagram, buffer.append(datagram.size()));
		if (Err::ok != pull_session_id(buffer, id) || session.session_id != id ||
		    Err::ok != codec.open(buffer, 0, kind))
		{
			return {};
		}
		return { buffer.data().begin(), buffer.data().end() };
	}
};

/** Worker 0 of two, with a fake vpns0 and a UDP socket. */
struct DataPath
{
	loop::EventLoop loop;
	BufferPool pool{ 128 };
	server::SessionTable table{};
	server::SlotOwners owners;
	sockaddr_in server_address{};
	UniqueFd server_udp = udp_socket(server_address);
	UniqueFd tun;      // the worker's end
	UniqueFd internet; // the kernel's end of the fake vpns0
	std::vector<std::pair<std::uint8_t, Bytes>> handed_over;
	std::vector<std::string> fatal;
	server::ServerSender sender{ table, server_udp.get() };
	server::TunRouter router;
	server::ClientReceiver receiver;
	std::vector<ctrl::Message> udp_control;

	explicit DataPath(bool allow_client_to_client = false, bool tun_offload = false)
	    : router(0, { SUBNET, std::array<std::uint8_t, 16>{ 0xFD, 0, 0, 8 } }, owners, table, pool,
	             sender,
	             [this](std::uint8_t worker, std::span<const std::uint8_t> packet)
	             {
		             handed_over.emplace_back(worker, Bytes(packet.begin(), packet.end()));
		             return true;
	             }),
	      receiver(table, pool, router, allow_client_to_client)
	{
		std::array<int, 2> ends{};

		EXPECT_EQ(0, ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
		                          ends.data()));
		tun.reset(ends[0]);
		internet.reset(ends[1]);
		EXPECT_EQ(Err::ok,
		          router.start(
		              loop, tun.get(), [this](const char* why) { fatal.emplace_back(why); }, tun_offload));
		EXPECT_EQ(Err::ok, receiver.start(
		                       loop, server_udp.get(), tun.get(),
		                       [this](server::DataSession&, const ctrl::Message& message)
		                       { udp_control.push_back(message); },
		                       [this](const char* why) { fatal.emplace_back(why); }, tun_offload));
	}

	~DataPath()
	{
		router.stop();
		receiver.stop();
	}

	DataPath(const DataPath&) = delete;
	DataPath& operator=(const DataPath&) = delete;

	/** @brief Makes a client this worker's session. */
	void add(TestClient& client, std::uint8_t worker = 0)
	{
		const std::uint8_t slot = server::slot_of(client.session.session_id);

		owners.set(slot, worker);
		if (0 == worker)
		{
			table[slot] = &client.session;
		}
	}

	/** @brief Lets the loop handle what is waiting. */
	void spin()
	{
		for (int i = 0; 5 > i; ++i)
		{
			(void)uv_run(loop.get(), UV_RUN_NOWAIT);
		}
	}

	/** @brief Writes a packet into the fake vpns0, as the kernel would. */
	void from_internet(const Bytes& packet)
	{
		EXPECT_EQ(static_cast<ssize_t>(packet.size()),
		          ::send(internet.get(), packet.data(), packet.size(), 0));
	}
};

} // namespace vpn::test

#endif // VPN_TESTS_DATA_PATH_FIXTURE_HPP
