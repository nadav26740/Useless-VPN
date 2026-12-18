// Test mode --no-tun: echo replies for the server's addresses (SRD/docs/07-test-server.md §1).
#include "test_main.hpp"
#include "vpn/server/echo_tun.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <poll.h>
#include <unistd.h>
#include <vector>

using namespace vpn;

namespace
{

const TunConfig::Ip4 SERVER{ 10, 8, 0, 1 };
const TunConfig::Ip4 CLIENT{ 10, 8, 0, 2 };
const std::array<std::uint8_t, 16> SERVER6{ 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
const std::array<std::uint8_t, 16> CLIENT6{ 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };

/** The one's-complement sum of 16-bit words, folded: 0xFFFF over data with a right checksum. */
std::uint16_t ones_sum(const std::vector<std::uint8_t>& data, std::uint32_t sum = 0)
{
	for (std::size_t i = 0; i < data.size(); i += 2)
	{
		sum += static_cast<std::uint32_t>(data[i] << 8U);
		sum += (i + 1 < data.size()) ? data[i + 1] : 0U;
	}
	while (0 != (sum >> 16U))
	{
		sum = (sum & 0xFFFFU) + (sum >> 16U);
	}
	return static_cast<std::uint16_t>(sum);
}

std::vector<std::uint8_t> echo4(const TunConfig::Ip4& from, const TunConfig::Ip4& to,
                                std::uint8_t type = 8)
{
	std::vector<std::uint8_t> packet{
		0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, 1, 0, 0, // version … protocol, header checksum
	};
	packet.insert(packet.end(), from.begin(), from.end());
	packet.insert(packet.end(), to.begin(), to.end());
	const std::vector<std::uint8_t> icmp{ type, 0, 0, 0, 0xAB, 0xCD, 0, 1, 'p', 'i', 'n', 'g', '!' };

	packet.insert(packet.end(), icmp.begin(), icmp.end());
	packet[3] = static_cast<std::uint8_t>(packet.size());
	return packet;
}

std::vector<std::uint8_t> echo6(const std::array<std::uint8_t, 16>& from,
                                const std::array<std::uint8_t, 16>& to)
{
	constexpr std::size_t FROM = 8;
	constexpr std::size_t TO = FROM + 16;
	constexpr std::size_t ICMP = TO + 16;
	const std::array<std::uint8_t, 11> icmp{ 128, 0, 0, 0, 0x12, 0x34, 0, 7, 'x', 'y', 'z' };
	// Sized first and filled in place: g++ 13 at -O2 takes vector::insert of these ranges for an
	// out-of-bounds memcpy (-Warray-bounds, a false positive).
	std::vector<std::uint8_t> packet(ICMP + icmp.size());

	packet[0] = 0x60;
	packet[5] = static_cast<std::uint8_t>(icmp.size());
	packet[6] = 58; // ICMPv6
	packet[7] = 64; // hop limit
	std::ranges::copy(from, packet.begin() + FROM);
	std::ranges::copy(to, packet.begin() + TO);
	std::ranges::copy(icmp, packet.begin() + ICMP);
	return packet;
}

bool icmp4_checksum_ok(const std::vector<std::uint8_t>& packet)
{
	return 0xFFFF == ones_sum({ packet.begin() + 20, packet.end() });
}

bool icmp6_checksum_ok(const std::vector<std::uint8_t>& packet)
{
	const std::vector<std::uint8_t> addresses(packet.begin() + 8, packet.begin() + 40);
	const std::vector<std::uint8_t> icmp(packet.begin() + 40, packet.end());

	return 0xFFFF == ones_sum(icmp, ones_sum(addresses) + static_cast<std::uint32_t>(icmp.size()) + 58U);
}

} // namespace

TEST(ipv4_echo_request_to_the_server_gets_a_reply)
{
	std::vector<std::uint8_t> packet = echo4(CLIENT, SERVER);

	ASSERT_TRUE(server::make_echo_reply(packet, SERVER, std::nullopt));
	EXPECT_EQ(0, packet[20]); // echo reply
	EXPECT_TRUE(std::equal(SERVER.begin(), SERVER.end(), packet.begin() + 12));
	EXPECT_TRUE(std::equal(CLIENT.begin(), CLIENT.end(), packet.begin() + 16));
	EXPECT_TRUE(icmp4_checksum_ok(packet));
	EXPECT_EQ('p', packet[28]); // the payload is kept
}

TEST(ipv6_echo_request_to_the_server_gets_a_reply)
{
	std::vector<std::uint8_t> packet = echo6(CLIENT6, SERVER6);

	ASSERT_TRUE(server::make_echo_reply(packet, SERVER, SERVER6));
	EXPECT_EQ(129, packet[40]);
	EXPECT_TRUE(std::equal(SERVER6.begin(), SERVER6.end(), packet.begin() + 8));
	EXPECT_TRUE(std::equal(CLIENT6.begin(), CLIENT6.end(), packet.begin() + 24));
	EXPECT_TRUE(icmp6_checksum_ok(packet));
}

TEST(everything_else_is_left_alone)
{
	std::vector<std::uint8_t> other_host = echo4(CLIENT, { 10, 8, 0, 3 });
	std::vector<std::uint8_t> reply = echo4(CLIENT, SERVER, 0);
	std::vector<std::uint8_t> truncated = echo4(CLIENT, SERVER);
	std::vector<std::uint8_t> v6_off = echo6(CLIENT6, SERVER6);
	std::vector<std::uint8_t> empty;
	const std::vector<std::uint8_t> before = other_host;

	truncated.resize(24);
	EXPECT_TRUE(!server::make_echo_reply(other_host, SERVER, SERVER6));
	EXPECT_TRUE(!server::make_echo_reply(reply, SERVER, SERVER6));
	EXPECT_TRUE(!server::make_echo_reply(truncated, SERVER, SERVER6));
	EXPECT_TRUE(!server::make_echo_reply(v6_off, SERVER, std::nullopt));
	EXPECT_TRUE(!server::make_echo_reply(empty, SERVER, SERVER6));
	EXPECT_TRUE(before == other_host);
}

TEST(echo_tun_answers_on_its_socket_pair)
{
	loop::EventLoop loop;
	server::EchoTun tun(SERVER, std::nullopt);

	ASSERT_EQ(Err::ok, tun.start(loop));
	const std::vector<std::uint8_t> dropped = echo4(CLIENT, { 10, 8, 0, 3 });
	const std::vector<std::uint8_t> request = echo4(CLIENT, SERVER);

	ASSERT_EQ(static_cast<ssize_t>(dropped.size()), ::write(tun.worker_fd(), dropped.data(), dropped.size()));
	ASSERT_EQ(static_cast<ssize_t>(request.size()), ::write(tun.worker_fd(), request.data(), request.size()));
	std::array<std::uint8_t, 2048> got{};
	ssize_t size = -1;

	for (int i = 0; 1000 > i && 0 > size; ++i)
	{
		(void)uv_run(loop.get(), UV_RUN_NOWAIT);
		size = ::read(tun.worker_fd(), got.data(), got.size());
		if (0 > size)
		{
			(void)::poll(nullptr, 0, 1);
		}
	}
	ASSERT_EQ(static_cast<ssize_t>(request.size()), size); // only the reply came back
	EXPECT_EQ(0, got[20]);
	EXPECT_EQ(1U, tun.answered());
	tun.stop();
}
