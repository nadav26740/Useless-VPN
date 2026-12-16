/**
 * @file bench_data_path.cpp
 * @brief Throughput benchmark of the per-packet data path, for profiling. No root needed.
 *
 * One libuv loop runs the real client modules (OutgoingModule, Sender, UdpTransport or TcpTransport,
 * IncomingModule) and the real server modules (ClientReceiver, TunRouter, ServerSender). They talk
 * over loopback UDP or TCP. Each TUN device is a SOCK_SEQPACKET pair: the benchmark writes IP
 * packets into one end and counts what comes out of the other.
 *
 * With --offload server|client|both the server's vpns0, the client's tun0 or both have TCP
 * offloads (vpn/offload.hpp; 1 means both). Then the packets are TCP
 * segments of one flow, the internet writes super-packets of --burst segments, and the server joins
 * the client's segments before it writes them. Counts are always in segments.
 *
 * Usage: bench_data_path [--mode udp|tcp|crypto] [--dir up|down|both] [--size BYTES]
 *                        [--count PACKETS] [--burst PACKETS] [--offload none|server|client|both]
 *                        [--udp-offload 0|1] [--inner tcp|udp|udp-gso]
 */
#include "tcp_util.hpp"
#include "vpn/client/incoming.hpp"
#include "vpn/client/outgoing.hpp"
#include "vpn/client/sender.hpp"
#include "vpn/client/transport.hpp"
#include "vpn/framing.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/offload.hpp"
#include "vpn/os/udp_io.hpp"
#include "vpn/packet.hpp"
#include "vpn/server/client_receiver.hpp"
#include "vpn/server/server_sender.hpp"
#include "vpn/server/tun_router.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace
{

using namespace vpn;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;

constexpr std::uint8_t CLIENT_SLOT = 2;
constexpr std::uint32_t SESSION_ID = 0x42420000U | CLIENT_SLOT;
constexpr TunConfig::Ip4 SUBNET{ 10, 8, 0, 0 };
constexpr TunConfig::Ip4 CLIENT_IP{ 10, 8, 0, CLIENT_SLOT };
constexpr TunConfig::Ip4 INTERNET{ 8, 8, 8, 8 };
constexpr std::size_t POOL_SIZE = 512;
constexpr int IDLE_SPINS = 50; // loop turns without progress before a round counts its losses

enum class Mode
{
	udp,
	tcp,
	crypto
};

/** What the packets of a run with TUN offloads are. */
enum class Inner
{
	tcp,    /**< Segments of one TCP flow; an offloaded side sends super-packets. */
	udp,    /**< Datagrams sent one by one, as most programs do. */
	udp_gso /**< Datagrams sent with UDP_SEGMENT, as QUIC does: super-packets too. */
};

struct Options
{
	Mode mode = Mode::udp;
	bool up = true;
	bool down = true;
	std::size_t size = 1400;
	std::size_t count = 200000;
	std::size_t burst = 32;
	bool server_offload = false;
	bool client_offload = false;
	bool udp_offload = false;
	Inner inner = Inner::tcp;
};

[[noreturn]] void die(const char* what)
{
	std::fprintf(stderr, "bench: %s (%s)\n", what, std::strerror(errno));
	std::exit(1);
}

void check(bool ok, const char* what)
{
	if (!ok)
	{
		die(what);
	}
}

crypto::SecretKey secret_of(std::uint8_t value)
{
	crypto::SecretKey secret;

	std::ranges::fill(secret.span(), value);
	return secret;
}

/** @brief An IPv4 packet of @p size bytes; the routing code reads only the addresses. */
Bytes ipv4(TunConfig::Ip4 source, TunConfig::Ip4 destination, std::size_t size)
{
	Bytes packet(size, 0xAB);

	packet[0] = 0x45;
	packet[2] = static_cast<std::uint8_t>(size >> 8U);
	packet[3] = static_cast<std::uint8_t>(size);
	std::ranges::copy(source, packet.begin() + 12);
	std::ranges::copy(destination, packet.begin() + 16);
	return packet;
}

/** @brief A fake TUN device: [0] is the program's end, [1] the kernel's. */
std::array<UniqueFd, 2> fake_tun()
{
	std::array<int, 2> ends{};

	check(0 == ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()),
	      "socketpair");
	for (const int fd : ends)
	{
		const int size = 4 * 1024 * 1024; // capped by net.core.[rw]mem_max
		(void)::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
		(void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	}
	return { UniqueFd(ends[0]), UniqueFd(ends[1]) };
}

/** @brief Writes up to @p count copies of @p packet. @return How many went in. */
std::size_t inject(int fd, const Bytes& packet, std::size_t count)
{
	std::array<iovec, proto::IO_BATCH> parts{};
	std::array<mmsghdr, proto::IO_BATCH> messages{};
	const std::size_t batch = std::min(count, parts.size());

	for (std::size_t i = 0; batch > i; ++i)
	{
		parts[i] = { const_cast<std::uint8_t*>(packet.data()), packet.size() };
		messages[i].msg_hdr.msg_iov = &parts[i];
		messages[i].msg_hdr.msg_iovlen = 1;
	}
	const int sent = ::sendmmsg(fd, messages.data(), static_cast<unsigned>(batch), MSG_DONTWAIT);

	return (0 < sent) ? static_cast<std::size_t>(sent) : 0;
}

/** @return How many segments a message read from vpns0 with offloads holds. */
std::size_t segments_of(std::span<const std::uint8_t> message)
{
	if (offload::VNET_HEADER_SIZE > message.size())
	{
		return 0;
	}
	const offload::VnetHeader header =
	    offload::VnetHeader::read(message.first<offload::VNET_HEADER_SIZE>());
	const std::size_t payload = message.size() - offload::VNET_HEADER_SIZE - header.hdr_len;

	return (offload::VnetHeader::GSO_NONE == header.gso_type || 0 == header.gso_size)
	           ? 1
	           : (payload + header.gso_size - 1) / header.gso_size;
}

/** @brief Reads every waiting message of a vpns0 with offloads. @return How many segments. */
std::size_t drain_offload(int fd)
{
	static std::array<std::uint8_t, offload::VNET_HEADER_SIZE + offload::MAX_SUPER_READ> message{};
	std::size_t total = 0;

	while (true)
	{
		const ssize_t got = ::recv(fd, message.data(), message.size(), MSG_DONTWAIT);

		if (0 >= got)
		{
			return total;
		}
		total += segments_of(std::span(message).first(static_cast<std::size_t>(got)));
	}
}

/** @brief Reads every waiting packet. @return How many, and checks their size. */
std::size_t drain(int fd, std::size_t size)
{
	static std::array<std::array<std::uint8_t, 2048>, proto::IO_BATCH> storage{};
	std::array<iovec, proto::IO_BATCH> parts{};
	std::array<mmsghdr, proto::IO_BATCH> messages{};
	std::size_t total = 0;

	for (std::size_t i = 0; storage.size() > i; ++i)
	{
		parts[i] = { storage[i].data(), storage[i].size() };
		messages[i].msg_hdr.msg_iov = &parts[i];
		messages[i].msg_hdr.msg_iovlen = 1;
	}
	while (true)
	{
		const int got = ::recvmmsg(fd, messages.data(), static_cast<unsigned>(messages.size()),
		                           MSG_DONTWAIT, nullptr);

		if (0 >= got)
		{
			return total;
		}
		for (int i = 0; got > i; ++i)
		{
			if (size != messages[static_cast<std::size_t>(i)].msg_len)
			{
				std::fprintf(stderr, "bench: a packet of %u bytes, expected %zu\n",
				             messages[static_cast<std::size_t>(i)].msg_len, size);
				std::exit(1);
			}
		}
		total += static_cast<std::size_t>(got);
	}
}

/** @brief The server's UDP socket on 127.0.0.1 with a free port, stored in @p address. */
UniqueFd bound_udp(sockaddr_in& address)
{
	UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	socklen_t size = sizeof(address);
	const int buffer = 4 * 1024 * 1024; // capped by net.core.rmem_max

	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	check(fd && 0 == ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) &&
	          0 == ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size),
	      "server UDP socket");
	(void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
	return fd;
}

/** @brief Moves TLS bytes between two in-memory sessions until the handshake is done. */
void handshake(TlsSession& client, TlsSession& server)
{
	for (int round = 0; 20 > round; ++round)
	{
		Bytes bytes;

		(void)client.handshake();
		client.take_output(bytes);
		check(Err::ok == server.feed(bytes), "server feed");
		(void)server.handshake();
		bytes.clear();
		server.take_output(bytes);
		check(Err::ok == client.feed(bytes), "client feed");
		if (TlsState::open == client.state() && TlsState::open == server.state())
		{
			return;
		}
	}
	die("TLS handshake");
}

/** The client and server data paths on one loop, joined by loopback sockets. */
class Rig final : public client::IIncomingSink
{
public:
	Rig(bool tcp, bool server_offload, bool client_offload, bool udp_offload) : Rig(tcp)
	{
		offload_ = server_offload;
		udp_offload_ = udp_offload;
		if (udp_offload)
		{
			check(os::enable_udp_gro(server_udp_.get()) && os::udp_gso_supported(server_udp_.get()),
			      "UDP GSO and GRO");
			server_sender_.set_udp_gso(true);
		}
		router_.stop();
		receiver_.stop();
		start_server();
		client_offload_ = client_offload;
		outgoing_.stop();
		start_outgoing();
		udp_.close();
		open_client_udp();
		check(udp_offload == udp_.offload(), "client UDP offload");
	}

	explicit Rig(bool tcp)
	    : client_tls_ctx_(TlsContext::create(TlsRole::client, secret_of(1))),
	      server_tls_ctx_(TlsContext::create(TlsRole::server, secret_of(2))),
	      client_tls_(TlsSession::create(*client_tls_ctx_, server_public())),
	      tcp_(loop_), udp_(loop_, client_pool_), outgoing_(loop_, client_pool_),
	      sender_(tcp_, udp_, *client_tls_, client_codec_, client_pool_),
	      incoming_(*client_tls_, client_codec_, *this),
	      router_(0, { SUBNET, std::nullopt }, owners_, table_, server_pool_, server_sender_,
	              [](std::uint8_t, std::span<const std::uint8_t>) { return false; }),
	      receiver_(table_, server_pool_, router_, false)
	{
		check(nullptr != client_tls_ && nullptr != server_tls_ctx_, "TLS contexts");
		session_.tls = TlsSession::create(*server_tls_ctx_);
		check(nullptr != session_.tls, "server TLS session");
		handshake(*client_tls_, *session_.tls);

		check(Err::ok == client_keys_.install_initial(secret_of(9)), "client keys");
		check(Err::ok == session_.keys.install_initial(secret_of(9)), "server keys");
		session_.session_id = SESSION_ID;
		session_.tun_ip = CLIENT_IP;
		session_.udp_allowed = true;
		session_.transport = tcp ? server::Transport::tcp : server::Transport::udp;
		owners_.set(CLIENT_SLOT, 0);
		table_[CLIENT_SLOT] = &session_;

		start_server();
		start_client(tcp);
	}

	~Rig() override
	{
		outgoing_.stop();
		incoming_.stop();
		udp_.close();
		tcp_.close(0);
		router_.stop();
		receiver_.stop();
		session_.tcp.reset();
		listener_.reset();
		for (int i = 0; 10 > i; ++i)
		{
			(void)uv_run(loop_.get(), UV_RUN_NOWAIT);
		}
	}

	Rig(const Rig&) = delete;
	Rig& operator=(const Rig&) = delete;

	/** @brief One turn of the loop. */
	void spin()
	{
		(void)uv_run(loop_.get(), UV_RUN_NOWAIT);
	}

	[[nodiscard]] int client_app() const noexcept
	{
		return client_tun_[1].get();
	}

	[[nodiscard]] int internet() const noexcept
	{
		return server_tun_[1].get();
	}

	/** @brief For download: the server learns the client's UDP address from its first packet. */
	void prime_udp_peer()
	{
		Bytes packet = ipv4(CLIENT_IP, INTERNET, 64);

		if (client_offload_)
		{
			packet.insert(packet.begin(), offload::VNET_HEADER_SIZE, 0); // GSO_NONE
		}
		(void)inject(client_app(), packet, 1);
		for (int i = 0; 1000 > i && 0 == session_.udp_peer.sin_port; ++i)
		{
			spin();
			(void)(offload_ ? drain_offload(internet()) : drain(internet(), 64));
		}
		check(0 != session_.udp_peer.sin_port, "the server never saw a client datagram");
	}

	[[nodiscard]] std::uint64_t drops() const noexcept
	{
		return sender_.dropped() + outgoing_.dropped() + incoming_.dropped() + udp_.dropped() +
		       receiver_.dropped() + router_.dropped() + session_.counters.dropped;
	}

	// IIncomingSink: the parts of client::Session that a data packet goes through.
	void on_valid(ctrl::Channel /*channel*/) override
	{
		last_valid_ms_ = uv_now(loop_.get());
	}

	void on_packet(std::span<const std::uint8_t> packet) override
	{
		(void)outgoing_.write(packet);
	}

	void on_control(const ctrl::Message& /*message*/, ctrl::Channel /*channel*/) override
	{
	}

	void on_protocol_error(std::string_view reason) override
	{
		std::fprintf(stderr, "bench: client protocol error: %.*s\n", static_cast<int>(reason.size()),
		             reason.data());
		std::exit(1);
	}

	void on_tls_end(std::string_view reason) override
	{
		std::fprintf(stderr, "bench: client TLS ended: %.*s\n", static_cast<int>(reason.size()),
		             reason.data());
		std::exit(1);
	}

private:
	static std::optional<crypto::PublicKey> server_public()
	{
		crypto::PublicKey pub{};

		check(Err::ok == crypto::ed25519_public(secret_of(2), pub), "server key");
		return pub;
	}

	void start_server()
	{
		check(Err::ok == router_.start(
		                     loop_, server_tun_[0].get(), [](const char* why) { die(why); }, offload_),
		      "router start");
		check(Err::ok == receiver_.start(
		                     loop_, server_udp_.get(), server_tun_[0].get(),
		                     [](server::DataSession&, const ctrl::Message&) {},
		                     [](const char* why) { die(why); }, offload_, udp_offload_),
		      "receiver start");

		listener_ = loop::make_handle<uv_tcp_t>([this](uv_tcp_t* tcp)
		                                        { return uv_tcp_init(loop_.get(), tcp); });
		sockaddr_in any{};
		any.sin_family = AF_INET;
		any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		check(nullptr != listener_ &&
		          0 == uv_tcp_bind(listener_.get(), reinterpret_cast<const sockaddr*>(&any), 0),
		      "TCP listener");
		int name_size = sizeof(tcp_address_);
		check(0 == uv_tcp_getsockname(listener_.get(), reinterpret_cast<sockaddr*>(&tcp_address_),
		                              &name_size),
		      "TCP listener name");
		listener_->data = this;
		check(0 == uv_listen(reinterpret_cast<uv_stream_t*>(listener_.get()), 1,
		                     [](uv_stream_t* server, int status) noexcept
		                     {
			                     if (0 == status)
			                     {
				                     static_cast<Rig*>(server->data)->accept();
			                     }
		                     }),
		      "listen");
	}

	void accept()
	{
		session_.tcp = loop::make_handle<uv_tcp_t>([this](uv_tcp_t* tcp)
		                                           { return uv_tcp_init(loop_.get(), tcp); });
		check(nullptr != session_.tcp &&
		          0 == uv_accept(reinterpret_cast<uv_stream_t*>(listener_.get()),
		                         reinterpret_cast<uv_stream_t*>(session_.tcp.get())),
		      "accept");
		(void)uv_tcp_nodelay(session_.tcp.get(), 1);
		session_.tcp->data = this;
		check(0 == uv_read_start(
		               reinterpret_cast<uv_stream_t*>(session_.tcp.get()),
		               [](uv_handle_t* handle, std::size_t, uv_buf_t* buffer) noexcept
		               {
			               auto* const rig = static_cast<Rig*>(handle->data);

			               *buffer = uv_buf_init(rig->server_received_.data(),
			                                     static_cast<unsigned>(rig->server_received_.size()));
		               },
		               [](uv_stream_t* stream, ssize_t size, const uv_buf_t*) noexcept
		               { static_cast<Rig*>(stream->data)->server_read(size); }),
		      "server read start");
	}

	/** @brief What ServerSession::on_read and read_frames do with a data frame. */
	void server_read(ssize_t size)
	{
		check(0 <= size, "server TCP read");
		check(Err::ok == session_.tls->feed({ reinterpret_cast<const std::uint8_t*>(
		                                          server_received_.data()),
		                                      static_cast<std::size_t>(size) }),
		      "server feed");
		while (true)
		{
			std::size_t got = 0;
			const Err err = session_.tls->read(server_plain_, got);

			if (Err::again == err)
			{
				break;
			}
			check(Err::ok == err, "server TLS read");
			std::span<std::uint8_t> input(server_plain_.data(), got);
			Frame frame;

			while (Err::ok == server_framer_.next(input, frame))
			{
				session_.last_valid_ms = uv_now(loop_.get());
				receiver_.on_tcp_data(session_, frame.content);
			}
		}
		receiver_.flush_tun(); // what ServerSession::on_read does
		server_sender_.flush();
	}

	void start_client(bool tcp)
	{
		sender_.set_session_id(SESSION_ID);
		sender_.set_transport(tcp ? client::DataTransport::tcp : client::DataTransport::udp);
		incoming_.set_session_id(SESSION_ID);
		open_client_udp();
		if (tcp)
		{
			bool connected = false;

			check(Err::ok == tcp_.connect(
			                     tcp_address_, [&connected](Err err)
			                     { connected = Err::ok == err; },
			                     [this](std::span<const std::uint8_t> bytes)
			                     {
				                     // What client::Session::on_tcp_bytes does while running.
				                     check(Err::ok == client_tls_->feed(bytes), "client feed");
				                     incoming_.read_frames();
				                     (void)outgoing_.flush();
				                     (void)sender_.flush();
			                     },
			                     [](const char* why) { die(why); }),
			      "client TCP");
			for (int i = 0; 1000 > i && (!connected || nullptr == session_.tcp); ++i)
			{
				spin();
			}
			check(connected && nullptr != session_.tcp, "TCP connect");
		}
		start_outgoing();
	}

	void open_client_udp()
	{
		check(Err::ok == udp_.open(
		                     server_address_,
		                     [this](BufferPtr datagram)
		                     {
			                     (void)incoming_.on_datagram(*datagram, uv_now(loop_.get()));
			                     (void)sender_.flush();
		                     },
		                     [this] { (void)outgoing_.flush(); }, udp_offload_),
		      "client UDP");
	}

	void start_outgoing()
	{
		check(Err::ok == outgoing_.start(
		                     client_tun_[0].get(),
		                     [this](BufferPtr packet)
		                     { (void)sender_.send_packet(std::move(packet)); },
		                     [this] { (void)sender_.flush(); }, [](const char* why) { die(why); },
		                     client_offload_),
		      "outgoing start");
	}

	bool offload_ = false; // the server's
	bool client_offload_ = false;
	bool udp_offload_ = false; // GSO and GRO on both UDP sockets
	loop::EventLoop loop_;
	BufferPool client_pool_{ POOL_SIZE };
	BufferPool server_pool_{ POOL_SIZE };
	std::array<UniqueFd, 2> client_tun_ = fake_tun();
	std::array<UniqueFd, 2> server_tun_ = fake_tun();

	// Client.
	std::unique_ptr<TlsContext> client_tls_ctx_;
	std::unique_ptr<TlsContext> server_tls_ctx_;
	std::unique_ptr<TlsSession> client_tls_;
	SessionKeys client_keys_{ Role::client };
	PacketCodec client_codec_{ client_keys_ };
	client::TcpTransport tcp_;
	client::UdpTransport udp_;
	client::OutgoingModule outgoing_;
	client::Sender sender_;
	client::IncomingModule incoming_;
	std::uint64_t last_valid_ms_ = 0;

	// Server.
	server::DataSession session_;
	server::SessionTable table_{};
	server::SlotOwners owners_;
	sockaddr_in server_address_{};
	UniqueFd server_udp_ = bound_udp(server_address_);
	sockaddr_in tcp_address_{};
	loop::HandlePtr<uv_tcp_t> listener_;
	server::ServerSender server_sender_{ table_, server_udp_.get() };
	server::TunRouter router_;
	server::ClientReceiver receiver_;
	std::array<char, 65536> server_received_{};
	std::array<std::uint8_t, 16384> server_plain_{};
	TcpFramer server_framer_;
};

struct Result
{
	std::size_t sent = 0;
	std::size_t delivered = 0;
	double seconds = 0;
};

/** @brief Pushes packets through the rig in bursts, in one or both directions at once. */
Result pump_offload(Rig& rig, const Options& options);

Result pump(Rig& rig, const Options& options)
{
	if (options.server_offload || options.client_offload || Inner::tcp != options.inner)
	{
		return pump_offload(rig, options);
	}
	const Bytes up = ipv4(CLIENT_IP, INTERNET, options.size);
	const Bytes down = ipv4(INTERNET, CLIENT_IP, options.size);
	const std::size_t directions = (options.up ? 1U : 0U) + (options.down ? 1U : 0U);
	Result result;
	const auto start = Clock::now();

	while (result.sent < options.count)
	{
		std::size_t round_sent = 0;
		std::size_t round_got = 0;
		const std::size_t burst = std::min(options.burst, (options.count - result.sent) / directions + 1);

		if (options.up)
		{
			round_sent += inject(rig.client_app(), up, burst);
		}
		if (options.down)
		{
			round_sent += inject(rig.internet(), down, burst);
		}
		for (int idle = 0; round_got < round_sent && IDLE_SPINS > idle;)
		{
			rig.spin();
			const std::size_t got = (options.up ? drain(rig.internet(), options.size) : 0) +
			                        (options.down ? drain(rig.client_app(), options.size) : 0);

			round_got += got;
			idle = (0 == got) ? idle + 1 : 0;
		}
		result.sent += round_sent;
		result.delivered += round_got;
		if (0 == round_sent)
		{
			rig.spin(); // the fake TUN is full: let the loop catch up
		}
	}
	result.seconds = std::chrono::duration<double>(Clock::now() - start).count();
	return result;
}

/** @brief Writes each packet once. @return How many went in. */
std::size_t inject_all(int fd, const std::vector<Bytes>& packets)
{
	std::array<iovec, proto::IO_BATCH> parts{};
	std::array<mmsghdr, proto::IO_BATCH> messages{};
	const std::size_t batch = std::min(packets.size(), parts.size());

	for (std::size_t i = 0; batch > i; ++i)
	{
		parts[i] = { const_cast<std::uint8_t*>(packets[i].data()), packets[i].size() };
		messages[i].msg_hdr.msg_iov = &parts[i];
		messages[i].msg_hdr.msg_iovlen = 1;
	}
	const int sent = ::sendmmsg(fd, messages.data(), static_cast<unsigned>(batch), MSG_DONTWAIT);

	return (0 < sent) ? static_cast<std::size_t>(sent) : 0;
}

/** @return Packet @p index of a flow, or with a bigger payload the super-packet that starts there. */
Bytes flow_packet(Inner inner, std::size_t index, std::size_t payload, std::size_t size)
{
	if (Inner::tcp == inner)
	{
		return test::tcp::segment({ .sequence = static_cast<std::uint32_t>(1 + index * payload),
		                            .id = static_cast<std::uint16_t>(index),
		                            .payload = size });
	}
	return test::udp::datagram({ .id = static_cast<std::uint16_t>(index), .payload = size });
}

/**
 * @brief pump() with one TCP or UDP flow: each round the client's app and the internet send a run
 *        of consecutive segments or datagrams, as one super-packet where their side has offloads and
 *        the sender uses them, otherwise one by one.
 */
Result pump_offload(Rig& rig, const Options& options)
{
	const bool tcp = Inner::tcp == options.inner;
	const std::size_t headers = test::tcp::IP4 + (tcp ? test::tcp::TCP : test::udp::UDP);
	const std::size_t payload = std::max(options.size, headers + 1) - headers;
	const std::size_t burst =
	    std::min(options.burst, (offload::MAX_SUPER_PACKET - headers) / payload);

	// What one side sends per round, each with a virtio-net header when the side has offloads.
	const auto messages_of = [&](bool towards_client, bool offloaded)
	{
		const bool super = offloaded && Inner::udp != options.inner;
		std::vector<Bytes> messages;

		for (std::size_t i = 0; (super ? 1 : burst) > i; ++i)
		{
			const Bytes packet = flow_packet(options.inner, i, payload, super ? payload * burst : payload);
			Bytes message(offloaded ? offload::VNET_HEADER_SIZE : 0);

			if (super)
			{
				offload::VnetHeader{ 0,
					                 tcp ? offload::VnetHeader::GSO_TCPV4 : offload::VnetHeader::GSO_UDP_L4,
					                 static_cast<std::uint16_t>(headers),
					                 static_cast<std::uint16_t>(payload),
					                 test::tcp::IP4,
					                 static_cast<std::uint16_t>(tcp ? 16 : 6) }
				    .write(std::span(message).first<offload::VNET_HEADER_SIZE>());
			}
			const std::size_t at = message.size();
			message.resize(at + packet.size());
			std::ranges::copy(packet, message.begin() + static_cast<std::ptrdiff_t>(at));
			if (towards_client)
			{
				const auto source = message.begin() + static_cast<std::ptrdiff_t>(at) + 12;
				std::swap_ranges(source, source + 4, source + 4);
			}
			messages.push_back(std::move(message));
		}
		return messages;
	};
	const std::vector<Bytes> up = messages_of(false, options.client_offload);
	const std::vector<Bytes> down = messages_of(true, options.server_offload);
	const auto send = [&](int fd, const std::vector<Bytes>& messages)
	{ return inject_all(fd, messages) * (burst / messages.size()); };

	Result result;
	const auto start = Clock::now();

	while (result.sent < options.count)
	{
		std::size_t round_sent = 0;
		std::size_t round_got = 0;

		if (options.up)
		{
			round_sent += send(rig.client_app(), up);
		}
		if (options.down)
		{
			round_sent += send(rig.internet(), down);
		}
		const auto drain_side = [&](int fd, bool offload)
		{ return offload ? drain_offload(fd) : drain(fd, options.size); };

		for (int idle = 0; round_got < round_sent && IDLE_SPINS > idle;)
		{
			rig.spin();
			const std::size_t got =
			    (options.up ? drain_side(rig.internet(), options.server_offload) : 0) +
			    (options.down ? drain_side(rig.client_app(), options.client_offload) : 0);

			round_got += got;
			idle = (0 == got) ? idle + 1 : 0;
		}
		result.sent += round_sent;
		result.delivered += round_got;
		if (0 == round_sent)
		{
			rig.spin();
		}
	}
	result.seconds = std::chrono::duration<double>(Clock::now() - start).count();
	return result;
}

/** @brief Seal and open only: the cost of the packet crypto without any I/O. */
Result crypto_only(const Options& options)
{
	SessionKeys client_keys{ Role::client };
	SessionKeys server_keys{ Role::server };
	PacketCodec client_codec{ client_keys };
	PacketCodec server_codec{ server_keys };
	PacketBuffer buffer;
	const Bytes packet = ipv4(CLIENT_IP, INTERNET, options.size);
	Result result;

	check(Err::ok == client_keys.install_initial(secret_of(9)) &&
	          Err::ok == server_keys.install_initial(secret_of(9)),
	      "keys");
	const auto start = Clock::now();

	for (std::size_t i = 0; options.count > i; ++i)
	{
		PacketKind kind = PacketKind::control;

		buffer.reset();
		std::ranges::copy(packet, buffer.append(packet.size()));
		check(Err::ok == client_codec.seal(buffer, PacketKind::tunnel) &&
		          Err::ok == push_session_id(buffer, SESSION_ID),
		      "seal");
		std::uint32_t id = 0;
		check(Err::ok == pull_session_id(buffer, id) &&
		          Err::ok == server_codec.open(buffer, 0, kind),
		      "open");
		++result.delivered;
	}
	result.sent = options.count;
	result.seconds = std::chrono::duration<double>(Clock::now() - start).count();
	return result;
}

Options parse(int argc, char** argv)
{
	Options options;

	for (int i = 1; argc > i + 1; i += 2)
	{
		const std::string_view key = argv[i];
		const std::string_view value = argv[i + 1];
		const auto number = [&] { return static_cast<std::size_t>(std::strtoull(argv[i + 1], nullptr, 10)); };

		if ("--mode" == key)
		{
			options.mode = ("tcp" == value) ? Mode::tcp : ("crypto" == value) ? Mode::crypto : Mode::udp;
		}
		else if ("--dir" == key)
		{
			options.up = "down" != value;
			options.down = "up" != value;
		}
		else if ("--size" == key)
		{
			options.size = std::clamp<std::size_t>(number(), 28, proto::MAX_MTU);
		}
		else if ("--count" == key)
		{
			options.count = number();
		}
		else if ("--burst" == key)
		{
			options.burst = std::clamp<std::size_t>(number(), 1, proto::IO_BATCH);
		}
		else if ("--inner" == key)
		{
			options.inner = ("udp" == value)       ? Inner::udp
			                : ("udp-gso" == value) ? Inner::udp_gso
			                                       : Inner::tcp;
		}
		else if ("--udp-offload" == key)
		{
			options.udp_offload = "1" == value || "true" == value || "on" == value;
		}
		else if ("--offload" == key)
		{
			options.server_offload = "server" == value || "both" == value || "1" == value;
			options.client_offload = "client" == value || "both" == value || "1" == value;
		}
		else
		{
			std::fprintf(stderr, "bench: unknown option %s\n", argv[i]);
			std::exit(2);
		}
	}
	return options;
}

} // namespace

int main(int argc, char** argv)
{
	const Options options = parse(argc, argv);
	const char* const mode =
	    (Mode::udp == options.mode) ? "udp" : (Mode::tcp == options.mode) ? "tcp" : "crypto";
	const char* const dir = (options.up && options.down) ? "both" : options.up ? "up" : "down";
	Result result;
	std::uint64_t drops = 0;

	if (Mode::crypto == options.mode)
	{
		result = crypto_only(options);
	}
	else
	{
		Rig rig(Mode::tcp == options.mode, options.server_offload, options.client_offload,
		        options.udp_offload);

		if (options.down && Mode::udp == options.mode)
		{
			rig.prime_udp_peer();
		}
		result = pump(rig, options);
		drops = rig.drops();
	}
	const double pps = static_cast<double>(result.delivered) / result.seconds;

	const char* const offload = options.server_offload
	                                ? (options.client_offload ? "+offload" : "+server-offload")
	                                : (options.client_offload ? "+client-offload" : "");

	const char* const inner = (Inner::udp == options.inner)       ? " inner=udp"
	                          : (Inner::udp_gso == options.inner) ? " inner=udp-gso"
	                                                              : "";

	std::printf("mode=%s%s%s%s dir=%s size=%zu sent=%zu delivered=%zu drops=%llu time=%.3fs "
	            "pps=%.0f ns/pkt=%.0f Mbit/s=%.0f\n",
	            mode, offload, options.udp_offload ? "+udp-offload" : "", inner, dir, options.size, result.sent, result.delivered,
	            static_cast<unsigned long long>(drops), result.seconds, pps, 1e9 / pps,
	            pps * static_cast<double>(options.size) * 8 / 1e6);
	return 0;
}
