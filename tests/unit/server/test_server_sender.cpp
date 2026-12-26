#include "test_main.hpp"
#include "vpn/bytes.hpp"
#include "vpn/framing.hpp"
#include "vpn/server/server_sender.hpp"
#include "vpn/unique_fd.hpp"
#include "vpn/loop/uv.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

using namespace vpn;
using server::DataSession;
using server::ServerSender;
using Bytes = std::vector<std::uint8_t>;

namespace
{

constexpr std::uint8_t SLOT = 5;
constexpr int WAIT_MS = 2000;

crypto::SecretKey seed_of(std::uint8_t value)
{
	crypto::SecretKey seed;

	std::ranges::fill(seed.span(), value);
	return seed;
}

/** A UDP socket on 127.0.0.1 with a free port. */
UniqueFd udp_socket(sockaddr_in& address)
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

BufferPtr packet_of(BufferPool& pool, const Bytes& bytes)
{
	BufferPtr buffer = pool.acquire();

	std::ranges::copy(bytes, buffer->append(bytes.size()));
	return buffer;
}

/** Runs a TLS handshake in memory. */
void connect(TlsSession& client, TlsSession& server)
{
	Bytes bytes;

	for (int round = 0; 10 > round && TlsState::open != server.state(); ++round)
	{
		(void)client.handshake();
		bytes.clear();
		client.take_output(bytes);
		ASSERT_EQ(Err::ok, server.feed(bytes));
		(void)server.handshake();
		bytes.clear();
		server.take_output(bytes);
		ASSERT_EQ(Err::ok, client.feed(bytes));
	}
	ASSERT_TRUE(TlsState::open == client.state() && TlsState::open == server.state());
}

/** Both ends of one session: the server's DataSession and the client's keys and TLS. */
struct Peers
{
	std::unique_ptr<TlsContext> server_context = TlsContext::create(TlsRole::server, seed_of(2));
	std::unique_ptr<TlsContext> client_context = TlsContext::create(TlsRole::client, seed_of(1));
	std::unique_ptr<TlsSession> client_tls;
	SessionKeys client_keys{ Role::client };
	PacketCodec client_codec{ client_keys };
	DataSession session;
	server::SessionTable table{};

	Peers()
	{
		crypto::PublicKey host_key{};
		crypto::SecretKey secret;

		EXPECT_EQ(Err::ok, crypto::ed25519_public(seed_of(2), host_key));
		client_tls = TlsSession::create(*client_context, host_key);
		session.tls = TlsSession::create(*server_context);
		connect(*client_tls, *session.tls);
		std::ranges::fill(secret.span(), 9);
		EXPECT_EQ(Err::ok, session.keys.install_initial(secret));
		EXPECT_EQ(Err::ok, client_keys.install_initial(secret));
		session.session_id = server::make_session_id(0x1234, 0, SLOT);
		table[SLOT] = &session;
	}

	/** Decrypts TLS bytes and splits them into frames. */
	std::vector<Frame> frames_of(const Bytes& tls_bytes, Bytes& plain)
	{
		std::array<std::uint8_t, 4096> chunk{};
		std::vector<Frame> frames;
		TcpFramer framer;
		std::size_t got = 0;

		EXPECT_EQ(Err::ok, client_tls->feed(tls_bytes));
		while (Err::ok == client_tls->read(chunk, got))
		{
			plain.insert(plain.end(), chunk.begin(), chunk.begin() + static_cast<long>(got));
		}
		std::span<std::uint8_t> rest(plain);
		Frame frame;
		while (Err::ok == framer.next(rest, frame))
		{
			frames.push_back(frame);
		}
		EXPECT_TRUE(rest.empty());
		return frames;
	}
};

/** @brief Receives one datagram and opens it with the client's keys. */
Bytes receive_udp(int fd, Peers& peers, PacketKind& kind)
{
	PacketBuffer buffer;
	pollfd wait{ fd, POLLIN, 0 };
	std::uint32_t session_id = 0;

	EXPECT_EQ(1, ::poll(&wait, 1, WAIT_MS));
	const ssize_t size = ::recv(fd, buffer.tailroom().data(), buffer.tailroom().size(), 0);
	EXPECT_TRUE(0 < size);
	(void)buffer.append(static_cast<std::size_t>(size));
	EXPECT_EQ(Err::ok, pull_session_id(buffer, session_id));
	EXPECT_EQ(peers.session.session_id, session_id);
	EXPECT_EQ(Err::ok, peers.client_codec.open(buffer, 0, kind));
	return { buffer.data().begin(), buffer.data().end() };
}

} // namespace

TEST(udp_packets_reach_the_client_sealed)
{
	Peers peers;
	BufferPool pool(4);
	sockaddr_in server_address{};
	const UniqueFd server_fd = udp_socket(server_address);
	const UniqueFd client_fd = udp_socket(peers.session.udp_peer);
	ServerSender sender(peers.table, server_fd.get());
	PacketKind kind = PacketKind::control;

	peers.session.transport = server::Transport::udp;
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, { 0x45, 1, 2, 3 })));
	ASSERT_EQ(3U, pool.available()); // held until the flush
	sender.flush();
	ASSERT_EQ(4U, pool.available());
	ASSERT_TRUE((Bytes{ 0x45, 1, 2, 3 } == receive_udp(client_fd.get(), peers, kind)));
	ASSERT_TRUE(PacketKind::tunnel == kind);
	ASSERT_EQ(1U, peers.session.counters.tx_packets);

	ASSERT_EQ(Err::ok, sender.send_control_udp(peers.session,
	                                           { 0, ctrl::UdpProbePong{ 77 } }, pool.acquire()));
	sender.flush();
	const Bytes control = receive_udp(client_fd.get(), peers, kind);
	ctrl::Message message;
	ASSERT_TRUE(PacketKind::control == kind);
	ASSERT_EQ(Err::ok, ctrl::decode(control, message));
	ASSERT_EQ(77U, std::get<ctrl::UdpProbePong>(message.body).nonce);
}

TEST(datagrams_the_kernel_refuses_count_as_dropped_not_as_sent)
{
	Peers peers;
	BufferPool pool(8);
	sockaddr_in server_address{};
	const UniqueFd server_fd = udp_socket(server_address);
	const UniqueFd client_fd = udp_socket(peers.session.udp_peer);
	ServerSender sender(peers.table, server_fd.get());

	peers.session.transport = server::Transport::udp;
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, { 0x45, 1 })));
	sender.flush();
	ASSERT_EQ(0U, sender.refused());

	peers.session.udp_peer.sin_port = 0; // the kernel refuses to send there
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, { 0x45, 2 })));
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, { 0x45, 3 })));
	ASSERT_EQ(Err::ok, sender.send_control_udp(peers.session,
	                                           { 0, ctrl::UdpProbePong{ 1 } }, pool.acquire()));
	sender.flush();
	ASSERT_EQ(3U, sender.refused());
	ASSERT_EQ(1U, peers.session.counters.tx_packets);
	ASSERT_EQ(2U, peers.session.counters.dropped); // the control message is no packet

	// A session that ended before the flush isn't touched.
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, { 0x45, 4 })));
	peers.table[SLOT] = nullptr;
	sender.flush();
	ASSERT_EQ(4U, sender.refused());
	ASSERT_EQ(2U, peers.session.counters.dropped);
	ASSERT_EQ(8U, pool.available());
}

TEST(tcp_packets_and_control_go_through_tls_and_the_socket)
{
	Peers peers;
	BufferPool pool(4);
	loop::EventLoop loop;
	std::array<int, 2> ends{};
	Bytes received(65536);

	ASSERT_EQ(0, ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends.data()));
	const UniqueFd client_end(ends[1]);
	peers.session.tcp = loop::make_handle<uv_tcp_t>(
	    [&](uv_tcp_t* tcp) { return uv_tcp_init(loop.get(), tcp); });
	ASSERT_EQ(0, uv_tcp_open(peers.session.tcp.get(), ends[0]));
	ServerSender sender(peers.table, -1);

	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, { 0x45, 7 })));
	ASSERT_EQ(Err::ok, sender.send_control(peers.session, { 3, ctrl::Pong{} }));
	sender.flush();
	ASSERT_EQ(4U, pool.available()); // TCP packets go into TLS at once
	ASSERT_EQ(0U, ServerSender::tcp_backlog(peers.session)); // written at once: the socket has room
	(void)uv_run(loop.get(), UV_RUN_NOWAIT);

	const ssize_t size = ::recv(client_end.get(), received.data(), received.size(), 0);
	ASSERT_TRUE(0 < size);
	received.resize(static_cast<std::size_t>(size));
	Bytes plain;
	const std::vector<Frame> frames = peers.frames_of(received, plain);
	ASSERT_EQ(2U, frames.size());
	ASSERT_EQ(proto::FRAME_DATA, frames[0].type);
	ASSERT_TRUE((Bytes{ 0x45, 7 } == Bytes(frames[0].content.begin(), frames[0].content.end())));
	ASSERT_EQ(proto::FRAME_CONTROL, frames[1].type);
	ctrl::Message message;
	ASSERT_EQ(Err::ok, ctrl::decode(frames[1].content, message));
	ASSERT_EQ(3U, message.request_id);

	peers.table[SLOT] = nullptr;
	peers.session.tcp.reset();
}

TEST(a_full_tcp_queue_drops_packets_before_tls)
{
	Peers peers;
	BufferPool pool(2);
	ServerSender sender(peers.table, -1);
	std::size_t accepted = 0;
	std::size_t refused = 0;
	Bytes output;
	Bytes plain;

	// Without a TCP handle nothing is written, so the TLS output grows.
	while (0 == refused || 1000 > accepted + refused)
	{
		if (sender.send_packet(peers.session, packet_of(pool, Bytes(1400, 0x45))))
		{
			++accepted;
		}
		else
		{
			++refused;
		}
	}
	// Each packet costs its frame header and a TLS record header and tag too.
	ASSERT_TRUE(proto::TCP_HIGH_WATER / (1400 + 64) <= accepted);
	ASSERT_TRUE(proto::TCP_HIGH_WATER / 1400 + 1 >= accepted);
	ASSERT_EQ(refused, peers.session.counters.dropped);
	ASSERT_EQ(Err::ok, sender.send_control(peers.session, { 0, ctrl::Pong{} })); // never dropped

	peers.session.tls->take_output(output);
	const std::vector<Frame> frames = peers.frames_of(output, plain);
	ASSERT_EQ(accepted + 1, frames.size()); // every accepted packet is complete
}

namespace
{

/** @return How many TLS records @p bytes holds. */
std::size_t records_in(const Bytes& bytes)
{
	constexpr std::size_t RECORD_HEADER = 5;
	std::size_t count = 0;

	for (std::size_t at = 0; at + RECORD_HEADER <= bytes.size(); ++count)
	{
		at += RECORD_HEADER + bytes::get<std::uint16_t>(bytes.data() + at + 3);
	}
	return count;
}

} // namespace

TEST(tcp_frames_of_a_burst_share_one_record)
{
	Peers peers;
	BufferPool pool(4);
	ServerSender sender(peers.table, -1);
	Bytes output;
	Bytes plain;

	for (int i = 0; 20 > i; ++i)
	{
		ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, Bytes(100, 0x45))));
	}
	ASSERT_EQ(4U, pool.available()); // the frames were copied out of the buffers
	ASSERT_EQ(0U, peers.session.tls->output_size()); // nothing goes to TLS before the flush
	sender.flush();
	peers.session.tls->take_output(output);
	ASSERT_EQ(1U, records_in(output));
	ASSERT_EQ(20U, peers.frames_of(output, plain).size());
}

TEST(a_full_record_starts_another)
{
	Peers peers;
	BufferPool pool(4);
	ServerSender sender(peers.table, -1);
	Bytes output;
	Bytes plain;

	// 15 frames of 1403 bytes don't fit into one record of 16384.
	for (int i = 0; 15 > i; ++i)
	{
		ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, Bytes(1400, 0x45))));
	}
	sender.flush();
	peers.session.tls->take_output(output);
	ASSERT_EQ(2U, records_in(output));
	const std::vector<Frame> frames = peers.frames_of(output, plain);
	ASSERT_EQ(15U, frames.size());
	ASSERT_TRUE(std::ranges::all_of(frames, [](const Frame& frame) { return 1400 == frame.content.size(); }));
}

TEST(gathered_frames_of_an_ended_session_are_dropped)
{
	Peers peers;
	BufferPool pool(4);
	ServerSender sender(peers.table, -1);
	Bytes output;

	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, Bytes(100, 0x45))));
	peers.table[SLOT] = nullptr; // the session ends before the flush
	sender.flush();
	peers.session.tls->take_output(output);
	ASSERT_TRUE(output.empty());
}

TEST(a_udp_burst_with_gso_arrives_as_separate_sealed_datagrams)
{
	Peers peers;
	BufferPool pool(64);
	sockaddr_in server_address{};
	const UniqueFd server_fd = udp_socket(server_address);
	const UniqueFd client_fd = udp_socket(peers.session.udp_peer);
	ServerSender sender(peers.table, server_fd.get());
	std::vector<Bytes> sent;

	ASSERT_TRUE(os::udp_gso_supported(server_fd.get()));
	sender.set_udp_gso(true);
	peers.session.transport = server::Transport::udp;
	for (std::size_t i = 0; 41 > i; ++i)
	{
		// Same sizes make one GSO message; the last, shorter one ends it.
		Bytes packet(40 == i ? 300 : 1200, static_cast<std::uint8_t>(i));

		packet[0] = 0x45;
		sent.push_back(packet);
		ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, packet)));
	}
	sender.flush();
	ASSERT_TRUE(sender.udp_gso());
	ASSERT_EQ(64U, pool.available());
	for (const Bytes& packet : sent)
	{
		PacketKind kind = PacketKind::control;

		ASSERT_TRUE(packet == receive_udp(client_fd.get(), peers, kind));
		ASSERT_TRUE(PacketKind::tunnel == kind);
	}
}

TEST(paced_packets_leave_over_time_in_order)
{
	constexpr int PACKETS = 60; // 1000 bytes at 10 Mbit/s: 0.8 ms each, 48 ms together
	loop::EventLoop loop;
	Peers peers;
	BufferPool pool(PACKETS);
	sockaddr_in server_address{};
	const UniqueFd server_fd = udp_socket(server_address);
	const UniqueFd client_fd = udp_socket(peers.session.udp_peer);
	ServerSender sender(peers.table, server_fd.get());
	PacketKind kind = PacketKind::control;

	sender.pace_udp(loop, 10);
	peers.session.transport = server::Transport::udp;
	const std::uint64_t start = uv_hrtime();
	for (int i = 0; PACKETS > i; ++i)
	{
		Bytes packet(1000, static_cast<std::uint8_t>(i));

		ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, packet)));
	}
	sender.flush();
	ASSERT_TRUE(3 > peers.session.counters.tx_packets); // counted when they leave
	loop.run(); // until the timer has nothing left to do
	ASSERT_TRUE(40'000'000 < uv_hrtime() - start);
	ASSERT_EQ(static_cast<std::uint64_t>(PACKETS), peers.session.counters.tx_packets);
	ASSERT_EQ(0U, peers.session.counters.dropped);
	for (int i = 0; PACKETS > i; ++i)
	{
		const Bytes packet = receive_udp(client_fd.get(), peers, kind);

		ASSERT_EQ(static_cast<std::uint8_t>(i), packet[0]);
	}
	sender.stop_pacing();
}

TEST(a_full_pacing_queue_drops_and_a_move_to_tcp_empties_it)
{
	loop::EventLoop loop;
	Peers peers;
	BufferPool pool(80);
	sockaddr_in server_address{};
	const UniqueFd server_fd = udp_socket(server_address);
	const UniqueFd client_fd = udp_socket(peers.session.udp_peer);
	ServerSender sender(peers.table, server_fd.get());
	Bytes tls_bytes;
	Bytes plain;

	sender.pace_udp(loop, 1); // 64 packets wait at most
	peers.session.transport = server::Transport::udp;
	for (std::uint8_t i = 0; 66 > i; ++i)
	{
		ASSERT_EQ(64 > i, sender.send_packet(peers.session, packet_of(pool, Bytes(10, i))));
	}
	ASSERT_EQ(2U, peers.session.counters.dropped);
	ASSERT_EQ(2U, sender.pacing_dropped());

	peers.session.transport = server::Transport::tcp;
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, Bytes(10, 200))));
	ASSERT_EQ(80U, pool.available());
	ASSERT_EQ(65U, peers.session.counters.tx_packets);
	sender.flush();
	peers.session.tls->take_output(tls_bytes);
	const std::vector<Frame> frames = peers.frames_of(tls_bytes, plain);
	ASSERT_EQ(65U, frames.size());
	ASSERT_EQ(0, frames[0].content[0]);
	ASSERT_EQ(200, frames[64].content[0]); // the new packet comes last

	peers.session.transport = server::Transport::udp;
	ASSERT_TRUE(sender.send_packet(peers.session, packet_of(pool, Bytes(10, 1))));
	peers.table[SLOT] = nullptr; // the session ends while its packet waits
	sender.stop_pacing();
	ASSERT_EQ(80U, pool.available());
}
