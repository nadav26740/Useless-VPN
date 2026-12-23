// What the client counts when the kernel refuses a datagram (SRD/docs/03-client-architecture.md §3).
#include "test_main.hpp"
#include "vpn/client/sender.hpp"
#include "vpn/client/transport.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <netinet/in.h>
#include <sys/socket.h>

using namespace vpn;
using namespace vpn::client;

namespace
{

crypto::SecretKey seed_of(std::uint8_t value)
{
	crypto::SecretKey seed;

	std::ranges::fill(seed.span(), value);
	return seed;
}

/** @return A port on 127.0.0.1 where nobody listens: it was free a moment ago. */
sockaddr_in closed_port()
{
	const UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	sockaddr_in address{};
	socklen_t size = sizeof(address);

	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	EXPECT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	EXPECT_EQ(0, ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size));
	return address;
}

BufferPtr packet_of(BufferPool& pool, std::size_t size)
{
	BufferPtr buffer = pool.acquire();

	std::fill_n(buffer->append(size), size, std::uint8_t{ 0x45 });
	return buffer;
}

} // namespace

TEST(refused_datagrams_count_as_dropped_not_as_sent)
{
	loop::EventLoop loop;
	BufferPool pool(8);
	TcpTransport tcp(loop);
	UdpTransport udp(loop, pool);
	const std::unique_ptr<TlsContext> context = TlsContext::create(TlsRole::client, seed_of(1));
	const std::unique_ptr<TlsSession> tls = TlsSession::create(*context);
	SessionKeys keys(Role::client);
	PacketCodec codec(keys);
	Sender sender(tcp, udp, *tls, codec, pool);

	ASSERT_EQ(Err::ok, keys.install_initial(seed_of(9)));
	ASSERT_EQ(Err::ok, udp.open(closed_port(), [](const BufferPtr&) {}));
	sender.set_transport(DataTransport::udp);

	// The first datagram leaves, and the answer is an ICMP error: the kernel refuses the next send.
	ASSERT_EQ(Err::ok, sender.send_packet(packet_of(pool, 100)));
	(void)sender.flush();
	ASSERT_EQ(1U, sender.sent());
	ASSERT_EQ(100U, sender.sent_bytes());
	ASSERT_EQ(0U, udp.dropped());

	ASSERT_EQ(Err::ok, sender.send_packet(packet_of(pool, 200)));
	ASSERT_EQ(Err::ok, sender.send_packet(packet_of(pool, 300)));
	(void)sender.flush();
	ASSERT_EQ(1U, sender.sent());
	ASSERT_EQ(100U, sender.sent_bytes());
	ASSERT_EQ(2U, udp.dropped());
	ASSERT_EQ(2U, udp.unsent());
	ASSERT_EQ(500U, udp.unsent_bytes());
	ASSERT_EQ(8U, pool.available());
}
