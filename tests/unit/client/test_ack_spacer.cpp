#include "test_main.hpp"
#include "vpn/bytes.hpp"
#include "vpn/client/ack_spacer.hpp"
#include "vpn/client/sender.hpp"

#include <algorithm>
#include <netinet/in.h>
#include <sys/socket.h>
#include <vector>

using namespace vpn;
using namespace vpn::client;
using Bytes = std::vector<std::uint8_t>;

namespace
{

constexpr std::uint64_t START = 1'000'000'000;
constexpr std::uint64_t STEP = AckSpacer::INTERVAL_NS;
const Bytes TIMESTAMPS{ 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2 };
const Bytes SACK{ 1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2 };

/** @return A TCP segment from 10.8.0.2 or fd00:8::2. The checksums stay 0. */
Bytes segment(std::uint32_t number, std::uint16_t port = 1000, const Bytes& options = TIMESTAMPS,
              std::uint8_t flags = 0x10, std::size_t data = 0, bool ipv6 = false)
{
	const std::size_t ip = ipv6 ? 40 : 20;
	const std::size_t tcp = 20 + options.size();
	Bytes packet(ip + tcp + data);

	if (ipv6)
	{
		packet[0] = 0x60;
		bytes::put(packet.data() + 4, static_cast<std::uint16_t>(tcp + data));
		packet[6] = IPPROTO_TCP;
		packet[23] = 2;
	}
	else
	{
		packet[0] = 0x45;
		bytes::put(packet.data() + 2, static_cast<std::uint16_t>(packet.size()));
		packet[6] = 0x40; // DF
		packet[9] = IPPROTO_TCP;
		packet[12] = 10;
		packet[15] = 2;
	}
	bytes::put(packet.data() + ip, port);
	bytes::put(packet.data() + ip + 8, number);
	packet[ip + 12] = static_cast<std::uint8_t>(tcp / 4 << 4U);
	packet[ip + 13] = flags;
	std::ranges::copy(options, packet.begin() + static_cast<long>(ip) + 20);
	return packet;
}

/** A spacer, its buffers and the acknowledgement numbers it has released. */
struct Rig
{
	BufferPool pool{ AckSpacer::CAPACITY + 4 };
	AckSpacer spacer;
	std::vector<std::uint32_t> sent;

	BufferPtr push(const Bytes& packet)
	{
		const auto info = parse_ack(packet);
		BufferPtr buffer = pool.acquire();

		ASSERT_TRUE(info.has_value());
		std::ranges::copy(packet, buffer->append(packet.size()));
		return spacer.push(std::move(buffer), *info);
	}

	std::size_t release(std::uint64_t now)
	{
		const std::size_t before = sent.size();

		spacer.release(now, [this](BufferPtr packet) noexcept
		               { sent.push_back(parse_ack(packet->data())->number); });
		return sent.size() - before;
	}
};

} // namespace

TEST(only_bare_acknowledgements_are_recognised)
{
	const auto ack = parse_ack(segment(77));

	ASSERT_TRUE(ack.has_value());
	ASSERT_EQ(77U, ack->number);
	ASSERT_TRUE(ack->plain);
	ASSERT_TRUE(parse_ack(segment(77, 1000, {}))->plain);
	ASSERT_TRUE(!parse_ack(segment(77, 1000, SACK))->plain);
	ASSERT_TRUE(parse_ack(segment(77, 1000, TIMESTAMPS, 0x10, 0, true)).has_value()); // IPv6
	ASSERT_TRUE(ack->flow == parse_ack(segment(78))->flow);
	ASSERT_TRUE(ack->flow != parse_ack(segment(77, 1001))->flow);

	ASSERT_TRUE(!parse_ack(segment(77, 1000, TIMESTAMPS, 0x10, 1))); // data
	ASSERT_TRUE(!parse_ack(segment(77, 1000, TIMESTAMPS, 0x10, 1, true)));
	for (const std::uint8_t flags : Bytes{ 0x00, 0x02, 0x11, 0x12, 0x14, 0x30 })
	{
		ASSERT_TRUE(!parse_ack(segment(77, 1000, TIMESTAMPS, flags)));
	}
	Bytes other = segment(77);
	other[9] = IPPROTO_UDP;
	ASSERT_TRUE(!parse_ack(other));
	other = segment(77);
	other[7] = 1; // a fragment
	ASSERT_TRUE(!parse_ack(other));
}

TEST(malformed_packets_are_no_acknowledgements)
{
	for (const bool ipv6 : { false, true })
	{
		const Bytes good = segment(1, 1000, TIMESTAMPS, 0x10, 0, ipv6);

		for (std::size_t size = 0; good.size() > size; ++size)
		{
			ASSERT_TRUE(!parse_ack(std::span(good).first(size)));
		}
	}
	Bytes bad = segment(1);
	bad[0] = 0x4F; // an IP header longer than the packet
	ASSERT_TRUE(!parse_ack(bad));
	bad[0] = 0x44; // shorter than an IP header
	ASSERT_TRUE(!parse_ack(bad));
	bad = segment(1);
	bad[32] = 0x40; // a TCP header shorter than 20 bytes
	ASSERT_TRUE(!parse_ack(bad));
	for (const std::uint8_t length : Bytes{ 0, 1, 200 })
	{
		bad = segment(1);
		bad[43] = length; // of the timestamp option
		ASSERT_TRUE(!parse_ack(bad)->plain);
	}
}

TEST(groups_leave_at_the_interval)
{
	Rig rig;

	ASSERT_EQ(0U, rig.spacer.wait_ns(START));
	for (std::uint16_t port = 1; 7 >= port; ++port)
	{
		ASSERT_TRUE(nullptr == rig.push(segment(port, port)));
	}
	ASSERT_EQ(1U, rig.spacer.wait_ns(START));
	ASSERT_EQ(2U, rig.release(START)); // a long pause before saves up nothing
	ASSERT_EQ(0U, rig.release(START));
	ASSERT_EQ(STEP, rig.spacer.wait_ns(START));
	ASSERT_EQ(0U, rig.release(START + STEP - 1));
	ASSERT_EQ(2U, rig.release(START + STEP));
	ASSERT_EQ(3U, rig.release(START + 100 * STEP)); // late: up to 4, and 3 are left
	ASSERT_TRUE((std::vector<std::uint32_t>{ 1, 2, 3, 4, 5, 6, 7 } == rig.sent));
	ASSERT_EQ(0U, rig.spacer.queued());
	ASSERT_EQ(rig.pool.available(), AckSpacer::CAPACITY + 4);
}

TEST(a_newer_acknowledgement_replaces_the_last_one_of_its_connection)
{
	Rig rig;

	for (std::uint32_t number = 1; AckSpacer::REPLACE_FROM >= number; ++number)
	{
		ASSERT_TRUE(nullptr == rig.push(segment(number)));
	}
	ASSERT_EQ(0U, rig.spacer.replaced()); // few wait: all are sent
	for (std::uint32_t number = 100; 1100 > number; ++number)
	{
		ASSERT_TRUE(nullptr == rig.push(segment(number)));
	}
	ASSERT_EQ(1000U, rig.spacer.replaced());
	ASSERT_EQ(AckSpacer::REPLACE_FROM, rig.spacer.queued());
	for (std::uint64_t i = 0; 4 > i; ++i)
	{
		(void)rig.release(START + i * STEP);
	}
	ASSERT_EQ(1099U, rig.sent.back()); // the newest one always leaves
}

TEST(acknowledgements_that_say_more_are_kept)
{
	Rig rig;

	for (std::uint16_t port = 1; AckSpacer::REPLACE_FROM >= port; ++port)
	{
		(void)rig.push(segment(5, port));
	}
	(void)rig.push(segment(10));                         // another connection
	(void)rig.push(segment(10));                         // a duplicate reports a loss
	(void)rig.push(segment(9));                          // an older one
	(void)rig.push(segment(11, 1000, SACK));             // reports what is missing
	(void)rig.push(segment(12));                         // must not replace the SACK
	(void)rig.push(segment(13, 1000, TIMESTAMPS, 0x50)); // other flags: congestion
	ASSERT_EQ(0U, rig.spacer.replaced());
	ASSERT_EQ(AckSpacer::REPLACE_FROM + 6, rig.spacer.queued());

	(void)rig.push(segment(0xFFFFFFF0, 2000));
	(void)rig.push(segment(5, 2000)); // newer: the numbers wrap around
	ASSERT_EQ(1U, rig.spacer.replaced());
}

TEST(a_full_queue_gives_back_the_oldest)
{
	Rig rig;

	for (std::uint32_t i = 0; AckSpacer::CAPACITY > i; ++i)
	{
		ASSERT_TRUE(nullptr == rig.push(segment(i, static_cast<std::uint16_t>(i))));
	}
	const BufferPtr oldest = rig.push(segment(999, 999));
	ASSERT_TRUE(nullptr != oldest);
	const auto info = parse_ack(oldest->data());
	ASSERT_EQ(0U, info->number);
	ASSERT_EQ(AckSpacer::CAPACITY, rig.spacer.queued());
}

TEST(the_sender_spaces_acknowledgements_and_nothing_else)
{
	loop::EventLoop loop;
	BufferPool pool(64);
	TcpTransport tcp(loop);
	UdpTransport udp(loop, pool);
	crypto::SecretKey seed;
	std::ranges::fill(seed.span(), 1);
	const std::unique_ptr<TlsContext> context = TlsContext::create(TlsRole::client, seed);
	const std::unique_ptr<TlsSession> tls = TlsSession::create(*context);
	SessionKeys keys(Role::client);
	PacketCodec codec(keys);
	Sender sender(tcp, udp, *tls, codec, pool);
	const UniqueFd server(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	sockaddr_in address{};
	socklen_t size = sizeof(address);
	const auto send = [&](const Bytes& packet)
	{
		BufferPtr buffer = pool.acquire();

		std::ranges::copy(packet, buffer->append(packet.size()));
		ASSERT_EQ(Err::ok, sender.send_packet(std::move(buffer)));
	};

	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ASSERT_EQ(0, ::bind(server.get(), reinterpret_cast<const sockaddr*>(&address), size));
	ASSERT_EQ(0, ::getsockname(server.get(), reinterpret_cast<sockaddr*>(&address), &size));
	ASSERT_EQ(Err::ok, keys.install_initial(seed));
	ASSERT_EQ(Err::ok, udp.open(address, [](const BufferPtr&) {}));
	sender.set_transport(DataTransport::udp);
	sender.space_acks(loop,
	                  [&]
	                  {
		                  (void)sender.flush();
		                  if (23 <= sender.sent())
		                  {
			                  loop.stop();
		                  }
	                  });
	const std::uint64_t start = uv_hrtime();
	for (std::uint16_t port = 1; 20 >= port; ++port)
	{
		send(segment(1, port));
	}
	for (int i = 0; 3 > i; ++i)
	{
		send(segment(1, 1, TIMESTAMPS, 0x18, 100)); // data doesn't wait
	}
	(void)sender.flush();
	ASSERT_EQ(5U, sender.sent()); // the data and the first group
	loop.run();
	// 9 more groups. A late one may be double, so at least 5 intervals.
	ASSERT_TRUE(5 * STEP <= uv_hrtime() - start);
	ASSERT_EQ(23U, sender.sent());
	ASSERT_EQ(0U, sender.dropped() + udp.dropped());

	send(segment(2, 1));
	sender.set_transport(DataTransport::tcp); // what waits isn't lost
	for (int i = 0; 1'000'000 > i && 23 == sender.sent(); ++i)
	{
		(void)sender.flush(); // as the session does after every burst: its time has come soon
		(void)uv_run(loop.get(), UV_RUN_NOWAIT);
	}
	ASSERT_EQ(24U, sender.sent());
	udp.close();
}
