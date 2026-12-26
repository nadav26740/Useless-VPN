/**
 * @file test_session_loopback.cpp
 * @brief The real client against the real server on 127.0.0.1, no root (SRD/docs/08-testing.md §2).
 *
 * A ServerEngine runs one worker on its own thread. Its vpns0 is a SOCK_SEQPACKET pair that the test
 * holds, or EchoTun with --no-tun. Client NetEngines run on the test's thread with a socket pair as
 * tun0. UDP goes through a relay in the test, which reads the clear packet header (flags, key_id),
 * and can drop or block datagrams. TCP goes straight to the server.
 */
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/net_engine.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/protocol.hpp"
#include "vpn/server/server_engine.hpp"
#include "vpn/server/server_settings.hpp"
#include "vpn/server/udp_steering.hpp"
#include "vpn/unique_fd.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <chrono>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <span>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <variant>
#include <vector>

using namespace vpn;
namespace net = client::net;
namespace worker = server::worker;

namespace
{

using Bytes = std::vector<std::uint8_t>;
using Ip4 = TunConfig::Ip4;
using Clock = std::chrono::steady_clock;

constexpr int WAIT_MS = 5000;
constexpr std::uint64_t QUIET_MS = 300;
constexpr std::uint64_t DEAD_MS = 1200;
constexpr Ip4 SUBNET{ 10, 8, 0, 0 };
constexpr Ip4 SERVER_IP{ 10, 8, 0, 1 };
constexpr Ip4 INTERNET{ 8, 8, 8, 8 };
constexpr std::size_t IP4_HEADER = 20;
constexpr std::uint8_t PROTO_ICMP = 1;
constexpr std::uint8_t PROTO_UDP = 17;
constexpr std::size_t FLAGS_AT = proto::UDP_PREFIX_SIZE; // SRD/docs/02-protocol.md §3, §5
constexpr std::size_t KEY_ID_AT = FLAGS_AT + 1;
constexpr std::uint8_t FLAG_TUNNEL = 0x01;

/** Logs nothing. The server logs from its own thread. */
struct QuietLogger final : public Logger
{
	[[nodiscard]] bool enabled(LogLevel /*level*/) const noexcept override
	{
		return false;
	}

	void write(LogLevel /*level*/, std::string_view /*message*/) noexcept override
	{
	}
};

/** @return Client timings short enough for tests: QUIET, DEAD and the rekey probe shortened. */
client::NetTimings short_timings()
{
	client::NetTimings timings;

	timings.connect_ms = 1000;
	timings.handshake_ms = 1000;
	timings.tun_config_ms = 1000;
	timings.quiet_ms = QUIET_MS;
	timings.dead_ms = DEAD_MS;
	timings.probe_timeout_ms = 300;
	timings.switch_timeout_ms = 600;
	timings.rekey_timeout_ms = 1000;
	timings.rekey_probe_ms = 200;
	timings.tick_ms = 50;
	timings.linger_ms = 200;
	return timings;
}

/** @return A UDP socket bound to a free port on 127.0.0.1. */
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

/** @brief Makes a non-blocking SOCK_SEQPACKET pair, the stand-in for a TUN device. */
void tun_pair(UniqueFd& device, UniqueFd& kernel)
{
	std::array<int, 2> ends{};

	EXPECT_EQ(0, ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()));
	device.reset(ends[0]);
	kernel.reset(ends[1]);
}

/** @return An IPv4 UDP packet that carries a sequence number. */
Bytes numbered(Ip4 source, Ip4 destination, std::uint32_t number)
{
	Bytes packet(IP4_HEADER + 4, 0);

	packet[0] = 0x45;
	packet[3] = static_cast<std::uint8_t>(packet.size());
	packet[8] = 64;
	packet[9] = PROTO_UDP;
	std::ranges::copy(source, packet.begin() + 12);
	std::ranges::copy(destination, packet.begin() + 16);
	for (std::size_t i = 0; 4 > i; ++i)
	{
		packet[IP4_HEADER + i] = static_cast<std::uint8_t>(number >> (8U * (3 - i)));
	}
	return packet;
}

/** @return The sequence number of a numbered() packet, or nullopt for anything else. */
std::optional<std::uint32_t> number_of(const Bytes& packet)
{
	if (IP4_HEADER + 4 != packet.size() || PROTO_UDP != packet[9])
	{
		return std::nullopt;
	}
	std::uint32_t number = 0;

	for (std::size_t i = 0; 4 > i; ++i)
	{
		number = (number << 8U) | packet[IP4_HEADER + i];
	}
	return number;
}

/** @return An ICMP echo request. */
Bytes echo_request(Ip4 source, Ip4 destination)
{
	Bytes packet(IP4_HEADER + 16, 0);

	packet[0] = 0x45;
	packet[3] = static_cast<std::uint8_t>(packet.size());
	packet[8] = 64;
	packet[9] = PROTO_ICMP;
	std::ranges::copy(source, packet.begin() + 12);
	std::ranges::copy(destination, packet.begin() + 16);
	packet[IP4_HEADER] = 8; // echo request
	packet[IP4_HEADER + 5] = 7;   // identifier
	packet[IP4_HEADER + 7] = 1;   // sequence
	std::ranges::fill(packet.begin() + IP4_HEADER + 8, packet.end(), 0xAB);
	return packet;
}

/** @return The next packet waiting on a non-blocking packet socket, or nothing. */
Bytes take_packet(int fd)
{
	Bytes packet(4096);
	const ssize_t size = ::recv(fd, packet.data(), packet.size(), 0);

	packet.resize((0 < size) ? static_cast<std::size_t>(size) : 0);
	return packet;
}

/** What a Server is made with. */
struct ServerOptions
{
	server::TestOptions test;
	std::vector<Ip4> dns;
	bool authorize = true; /**< Put the test's client key in the authorized keys. */
	PostQuantum post_quantum = PostQuantum::optional;
};

/** One server worker on its own thread, and main's end of its bridge on the test's loop. */
struct Server
{
	QuietLogger logger;
	crypto::SecretKey seed;
	crypto::PublicKey key{};
	std::unique_ptr<TlsContext> tls;
	server::SessionRegistry registry{ {} };
	std::vector<std::unique_ptr<server::HandoverQueue>> handovers;
	server::WorkerBridge bridge;
	server::SocketGroup tcp;
	server::SocketGroup udp;
	UniqueFd vpns0;  // the kernel's end of the fake vpns0
	UniqueFd worker; // the engine's end
	std::vector<worker::Event> events;
	std::thread thread;
	bool stopped = false;

	Server(loop::EventLoop& loop, const ServerOptions& options, const crypto::PublicKey& client)
	{
		std::string error;

		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, crypto::ed25519_public(seed, key));
		tls = TlsContext::create(TlsRole::server, seed,
		                         { .post_quantum = options.post_quantum });
		EXPECT_TRUE(nullptr != tls);
		handovers.push_back(std::make_unique<server::HandoverQueue>(4));
		EXPECT_EQ(Err::ok, server::open_socket_group(server::SocketKind::tcp, { 127, 0, 0, 1 }, 0, 1,
		                                             tcp, error));
		EXPECT_EQ(Err::ok, server::open_socket_group(server::SocketKind::udp, { 127, 0, 0, 1 }, 0, 1,
		                                             udp, error));
		tun_pair(worker, vpns0);
		EXPECT_EQ(Err::ok, bridge.events.attach(loop, [this](worker::Event event)
		                                        { events.push_back(std::move(event)); }));
		server::EngineSetup setup;
		setup.udp_rate_mbit = server::ServerSettings{}.udp_rate_mbit; // paced, as by default

		setup.tcp_fd = tcp.sockets[0].get();
		setup.udp_fd = udp.sockets[0].get();
		setup.tun_fd = worker.get();
		setup.network = { SUBNET, 1400, std::nullopt, options.dns };
		setup.test = options.test;
		if (options.authorize)
		{
			setup.authorized = { { client, "alice" } };
		}
		thread = std::thread(
		    [this, setup]() mutable
		    {
			    server::ServerEngine engine(std::move(setup),
			                                { logger, *tls, registry, handovers, bridge });

			    engine.run();
		    });
	}

	~Server()
	{
		stop();
	}

	Server(const Server&) = delete;
	Server& operator=(const Server&) = delete;

	/** @brief STOP, wait for the thread, and let go of the test's loop. */
	void stop()
	{
		if (stopped)
		{
			return;
		}
		stopped = true;
		(void)bridge.commands.send(worker::Stop{});
		thread.join();
		bridge.events.detach();
	}

	/** @return How many events of a kind have arrived. */
	template <class Kind>
	[[nodiscard]] std::size_t count() const
	{
		return static_cast<std::size_t>(std::ranges::count_if(
		    events, [](const worker::Event& event) { return std::holds_alternative<Kind>(event); }));
	}

	/** @return The first event of a kind, or nullptr. */
	template <class Kind>
	[[nodiscard]] const Kind* event() const
	{
		for (const worker::Event& event : events)
		{
			if (const auto* const found = std::get_if<Kind>(&event))
			{
				return found;
			}
		}
		return nullptr;
	}
};

/**
 * The client's UDP goes to `front`, which forwards it from `back` to the server, and back. The
 * relay notes the clear header of every datagram it sees.
 */
struct Relay
{
	struct Seen
	{
		bool up = false; /**< Client to server. */
		bool tunnel = false;
		std::uint8_t key_id = 0;
	};

	sockaddr_in front_address{};
	UniqueFd front = udp_socket(front_address);
	sockaddr_in back_address{};
	UniqueFd back = udp_socket(back_address);
	sockaddr_in server{};
	std::optional<sockaddr_in> client;
	std::vector<Seen> seen;
	bool blocked = false;                     /**< Drop everything. */
	std::optional<std::uint8_t> drop_control; /**< Drop CONTROL from the client under this key. */
	std::size_t dropped = 0;
	Bytes datagram = Bytes(65536);

	explicit Relay(std::uint16_t server_port)
	{
		server.sin_family = AF_INET;
		server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		server.sin_port = htons(server_port);
	}

	[[nodiscard]] std::uint16_t port() const
	{
		return ntohs(front_address.sin_port);
	}

	void pump()
	{
		sockaddr_in source{};

		for (ssize_t size = 0; 0 < (size = receive(front.get(), source));)
		{
			client = source;
			if (note(true, static_cast<std::size_t>(size)))
			{
				send(back.get(), server, static_cast<std::size_t>(size));
			}
		}
		for (ssize_t size = 0; 0 < (size = receive(back.get(), source));)
		{
			if (note(false, static_cast<std::size_t>(size)) && client)
			{
				send(front.get(), *client, static_cast<std::size_t>(size));
			}
		}
	}

	/** @return Whether a datagram of that direction, kind and key went by. */
	[[nodiscard]] bool saw(bool up, bool tunnel, std::uint8_t key_id) const
	{
		return std::ranges::any_of(seen, [&](const Seen& one)
		                           { return up == one.up && tunnel == one.tunnel && key_id == one.key_id; });
	}

	/** @return How many tunnel datagrams went by in a direction. */
	[[nodiscard]] std::size_t tunnel_count(bool up) const
	{
		return static_cast<std::size_t>(std::ranges::count_if(
		    seen, [up](const Seen& one) { return up == one.up && one.tunnel; }));
	}

private:
	ssize_t receive(int fd, sockaddr_in& source)
	{
		socklen_t size = sizeof(source);

		return ::recvfrom(fd, datagram.data(), datagram.size(), 0, reinterpret_cast<sockaddr*>(&source),
		                  &size);
	}

	void send(int fd, const sockaddr_in& to, std::size_t size)
	{
		EXPECT_EQ(static_cast<ssize_t>(size), ::sendto(fd, datagram.data(), size, 0,
		                                               reinterpret_cast<const sockaddr*>(&to), sizeof(to)));
	}

	/** @return true to forward the datagram. */
	bool note(bool up, std::size_t size)
	{
		if (proto::UDP_PREFIX_SIZE + proto::HEADER_SIZE > size)
		{
			return !blocked;
		}
		const Seen one{ up, 0 != (FLAG_TUNNEL & datagram[FLAGS_AT]), datagram[KEY_ID_AT] };

		if (blocked || (up && !one.tunnel && drop_control && *drop_control == one.key_id))
		{
			++dropped;
			return false;
		}
		seen.push_back(one);
		return true;
	}
};

/** A client network thread's engine, run on the test's loop, with a socket pair as tun0. */
struct Client
{
	QuietLogger logger;
	client::NetBridge bridge;
	std::unique_ptr<client::NetEngine> engine;
	std::vector<net::Event> events;
	UniqueFd tun;      // the engine's end
	UniqueFd internet; // the kernel's end of the fake tun0

	explicit Client(loop::EventLoop& loop)
	{
		engine = std::make_unique<client::NetEngine>(loop, bridge, logger, short_timings());
		EXPECT_EQ(Err::ok, engine->start());
		EXPECT_EQ(Err::ok, bridge.events.attach(loop, [this](net::Event event)
		                                        { events.push_back(std::move(event)); }));
		tun_pair(tun, internet);
	}

	Client(const Client&) = delete;
	Client& operator=(const Client&) = delete;

	/** @brief Lets go of the test's loop. */
	void close()
	{
		bridge.events.detach();
		engine.reset();
	}

	void send(net::Command command)
	{
		ASSERT_EQ(Err::ok, bridge.commands.send(std::move(command)));
	}

	/** @return The first event of a kind, or nullptr. */
	template <class Kind>
	[[nodiscard]] const Kind* event() const
	{
		for (const net::Event& event : events)
		{
			if (const auto* const found = std::get_if<Kind>(&event))
			{
				return found;
			}
		}
		return nullptr;
	}

	/** @return The last event of a kind, or nullptr. */
	template <class Kind>
	[[nodiscard]] const Kind* last() const
	{
		for (auto it = events.rbegin(); events.rend() != it; ++it)
		{
			if (const auto* const found = std::get_if<Kind>(&*it))
			{
				return found;
			}
		}
		return nullptr;
	}

	/** @return The client's address in the tunnel. Call after SESSION_ESTABLISHED. */
	[[nodiscard]] Ip4 ip() const
	{
		const auto* const up = event<net::SessionEstablished>();

		return (nullptr == up) ? Ip4{} : up->config.tun_ip;
	}
};

/** The server, the relay and the clients, all sharing one client key. */
struct Lab
{
	loop::EventLoop loop;
	test::TempDir dir;
	std::string key_path = dir.file("client_key");
	crypto::PublicKey client_key{};
	std::unique_ptr<Server> server;
	std::unique_ptr<Relay> relay;
	std::vector<std::unique_ptr<Client>> clients;
	std::uint32_t next_number = 1;
	PostQuantum post_quantum = PostQuantum::optional; /**< Of clients that connect from now on. */

	explicit Lab(const ServerOptions& options = {})
	{
		crypto::SecretKey seed;

		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, crypto::ed25519_public(seed, client_key));
		EXPECT_EQ(Err::ok, keyfile::save_seed(key_path, seed, false));
		server = std::make_unique<Server>(loop, options, client_key);
		relay = std::make_unique<Relay>(server->udp.port);
	}

	/** @brief Ends the clients and the server, then lets the loop close their handles. */
	~Lab()
	{
		for (const std::unique_ptr<Client>& client : clients)
		{
			client->close();
		}
		server->stop();
		while (0 != uv_run(loop.get(), UV_RUN_DEFAULT))
		{
		}
	}

	Lab(const Lab&) = delete;
	Lab& operator=(const Lab&) = delete;

	/** @brief Runs the loop and the relay until `done`. @return done(). */
	bool run_until(const std::function<bool()>& done, int wait_ms = WAIT_MS)
	{
		const auto end = Clock::now() + std::chrono::milliseconds(wait_ms);

		while (Clock::now() < end)
		{
			(void)uv_run(loop.get(), UV_RUN_NOWAIT);
			relay->pump();
			if (done())
			{
				return true;
			}
			(void)::poll(nullptr, 0, 1);
		}
		return false;
	}

	/** @brief Runs for a while, whatever happens. */
	void run_for(int ms)
	{
		(void)run_until([] { return false; }, ms);
	}

	/** @return A new client. It doesn't connect yet. */
	Client& add_client()
	{
		clients.push_back(std::make_unique<Client>(loop));
		return *clients.back();
	}

	/** @brief Sends CONNECT. UDP goes through the relay. */
	void connect(Client& client, bool udp, std::uint32_t rekey_interval_s = proto::REKEY_INTERVAL_S)
	{
		net::Connect command;

		command.settings.server_ip = { 127, 0, 0, 1 };
		command.settings.tcp_port = server->tcp.port;
		command.settings.udp_port = relay->port();
		command.settings.udp_enabled = udp;
		command.settings.rekey_interval_s = rekey_interval_s;
		command.settings.client_key = key_path;
		command.settings.post_quantum = post_quantum;
		command.key_owner = ::getuid();
		command.host_key = server->key;
		client.send(std::move(command));
	}

	/** @brief Connects, waits for SESSION_ESTABLISHED and starts the data path. @return The event. */
	const net::SessionEstablished* establish(Client& client, bool udp,
	                                         std::uint32_t rekey_interval_s = proto::REKEY_INTERVAL_S)
	{
		connect(client, udp, rekey_interval_s);
		if (!run_until([&client] { return nullptr != client.event<net::SessionEstablished>(); }))
		{
			return nullptr;
		}
		client.send(net::StartData{ client.tun.get() });
		return client.event<net::SessionEstablished>();
	}

	/**
	 * @brief Sends a packet from the client's tun0 to the internet, then one back.
	 * @return true when both came out on the other side.
	 */
	bool exchange(Client& client)
	{
		const Bytes out = numbered(client.ip(), INTERNET, next_number++);
		const Bytes in = numbered(INTERNET, client.ip(), next_number++);

		return deliver(client.internet.get(), server->vpns0.get(), out) &&
		       deliver(server->vpns0.get(), client.internet.get(), in);
	}

	/**
	 * @brief Writes a packet into one TUN stand-in until it comes out of the other. START_DATA may
	 *        still be on its way, and the first packets after a switch may be lost.
	 * @return true when it came out.
	 */
	bool deliver(int from, int to, const Bytes& packet)
	{
		return run_until(
		    [&]
		    {
			    (void)::send(from, packet.data(), packet.size(), 0);
			    for (Bytes got = take_packet(to); !got.empty(); got = take_packet(to))
			    {
				    if (packet == got)
				    {
					    return true;
				    }
			    }
			    return false;
		    });
	}

	/** @return The server's sessions, or nothing after WAIT_MS. */
	std::vector<worker::SessionRow> sessions()
	{
		static std::uint64_t query = 100;
		const std::uint64_t id = ++query;
		std::vector<worker::SessionRow> rows;

		(void)server->bridge.commands.send(worker::QuerySessions{ id });
		(void)run_until(
		    [&]
		    {
			    for (const worker::Event& event : server->events)
			    {
				    const auto* const result = std::get_if<worker::SessionsResult>(&event);

				    if (nullptr != result && id == result->query)
				    {
					    rows = result->rows;
					    return true;
				    }
			    }
			    return false;
		    });
		return rows;
	}
};

} // namespace

TEST(a_tcp_session_carries_data_both_ways)
{
	Lab lab;
	Client& client = lab.add_client();
	const net::SessionEstablished* const up = lab.establish(client, false);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(client::DataTransport::tcp == up->transport);
	ASSERT_EQ(TunConfig::PREFIX_LEN, up->config.prefix_len);
	ASSERT_EQ(1400, up->config.mtu);
	ASSERT_TRUE(proto::Version::v3 == up->server.protocol);
	ASSERT_EQ(software_version(), std::string_view(up->server.software_version));
	ASSERT_TRUE(lab.exchange(client));
	ASSERT_EQ(0U, lab.relay->tunnel_count(true));

	const auto* const session_up = lab.server->event<worker::SessionUp>();

	ASSERT_TRUE(nullptr != session_up);
	ASSERT_EQ(std::string("alice"), session_up->name);
	ASSERT_TRUE(client.ip() == session_up->tun_ip);

	const std::vector<worker::SessionRow> rows = lab.sessions();

	ASSERT_EQ(1U, rows.size());
	ASSERT_TRUE(lab.client_key == rows[0].key);
	ASSERT_TRUE(server::Transport::tcp == rows[0].transport);
	ASSERT_TRUE(1 <= rows[0].rx_packets && 1 <= rows[0].tx_packets);
	ASSERT_TRUE(proto::Version::v3 == rows[0].client.protocol);
	ASSERT_EQ(software_version(), std::string_view(rows[0].client.software_version));
}

TEST(both_sides_show_the_key_exchange)
{
	const KeyExchange best =
	    ml_kem_available() ? KeyExchange::x25519mlkem768 : KeyExchange::x25519;

	for (const auto& [mode, expected] : { std::pair{ PostQuantum::optional, best },
	                                      std::pair{ PostQuantum::off, KeyExchange::x25519 } })
	{
		Lab lab({ .test = {}, .dns = {}, .authorize = true, .post_quantum = mode });
		Client& client = lab.add_client();
		const net::SessionEstablished* const up = lab.establish(client, true);

		ASSERT_TRUE(nullptr != up);
		ASSERT_TRUE(expected == up->server.key_exchange);
		ASSERT_TRUE(lab.exchange(client));

		const std::vector<worker::SessionRow> rows = lab.sessions();

		ASSERT_EQ(1U, rows.size());
		ASSERT_TRUE(expected == rows[0].client.key_exchange);
	}
}

TEST(a_client_that_requires_ml_kem_never_falls_back)
{
	if (!ml_kem_available())
	{
		SKIP("this OpenSSL has no ML-KEM");
	}
	Lab lab({ .test = {}, .dns = {}, .authorize = true, .post_quantum = PostQuantum::off });
	Client& client = lab.add_client();

	lab.post_quantum = PostQuantum::required;
	lab.connect(client, false);
	ASSERT_TRUE(
	    lab.run_until([&client] { return nullptr != client.event<net::ConnectionLost>(); }));
	ASSERT_TRUE(nullptr == client.event<net::SessionEstablished>());
	ASSERT_TRUE(std::string::npos !=
	            client.event<net::ConnectionLost>()->reason.find("post_quantum = required"));
	ASSERT_TRUE(lab.sessions().empty());
}

TEST(a_udp_session_carries_data_over_udp)
{
	Lab lab;
	Client& client = lab.add_client();
	const net::SessionEstablished* const up = lab.establish(client, true);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(client::DataTransport::udp == up->transport);
	ASSERT_TRUE(lab.exchange(client));
	ASSERT_TRUE(1 <= lab.relay->tunnel_count(true));
	ASSERT_TRUE(1 <= lab.relay->tunnel_count(false));

	const std::vector<worker::SessionRow> rows = lab.sessions();

	ASSERT_EQ(1U, rows.size());
	ASSERT_TRUE(server::Transport::udp == rows[0].transport);
}

TEST(tun_config_carries_the_pushed_dns)
{
	ServerOptions options;

	options.dns = { { 1, 1, 1, 1 }, { 9, 9, 9, 9 } };
	Lab lab(options);
	Client& client = lab.add_client();
	const net::SessionEstablished* const up = lab.establish(client, false);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(options.dns == up->config.dns);
}

TEST(no_tun_answers_a_ping_to_the_server)
{
	ServerOptions options;

	options.test.no_tun = true;
	Lab lab(options);
	Client& client = lab.add_client();

	ASSERT_TRUE(nullptr != lab.establish(client, true));
	const Bytes request = echo_request(client.ip(), SERVER_IP);
	Bytes reply;

	ASSERT_TRUE(lab.run_until(
	    [&]
	    {
		    (void)::send(client.internet.get(), request.data(), request.size(), 0);
		    reply = take_packet(client.internet.get());
		    return !reply.empty();
	    }));
	ASSERT_EQ(request.size(), reply.size());
	ASSERT_EQ(0, reply[IP4_HEADER]); // echo reply
	ASSERT_TRUE(std::ranges::equal(SERVER_IP, std::span(reply).subspan(12, 4)));
	ASSERT_TRUE(std::ranges::equal(client.ip(), std::span(reply).subspan(16, 4)));
	ASSERT_TRUE(std::ranges::equal(std::span(request).subspan(IP4_HEADER + 4),
	                               std::span(reply).subspan(IP4_HEADER + 4)));
}

TEST(an_idle_session_stays_up_on_heartbeats)
{
	Lab lab;
	Client& client = lab.add_client();

	ASSERT_TRUE(nullptr != lab.establish(client, false));
	// Without PONGs the session would be lost after DEAD_MS.
	lab.run_for(static_cast<int>(3 * DEAD_MS));
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>());
	ASSERT_TRUE(lab.exchange(client));
}

TEST(dropped_heartbeats_lose_the_connection_after_dead)
{
	ServerOptions options;

	options.test.drop_heartbeats = 1000;
	Lab lab(options);
	Client& client = lab.add_client();

	ASSERT_TRUE(nullptr != lab.establish(client, false));
	const auto start = Clock::now();

	ASSERT_TRUE(lab.run_until([&client] { return nullptr != client.event<net::ConnectionLost>(); },
	                          static_cast<int>(3 * DEAD_MS)));
	const auto waited =
	    std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();

	ASSERT_TRUE(static_cast<std::int64_t>(DEAD_MS - QUIET_MS) <= waited);
	// The client closed the connection, so the server ends the session too.
	ASSERT_TRUE(lab.run_until([&lab] { return nullptr != lab.server->event<worker::SessionDown>(); }));
}

TEST(rekeys_keep_udp_data_flowing)
{
	constexpr std::uint32_t FIRST = 1000000; // apart from exchange()'s numbers
	constexpr std::uint32_t WINDOW = 32;
	Lab lab;
	Client& client = lab.add_client();

	// The UDP_PROBE sent right after the first REKEY_ACK is dropped, so the data that follows it
	// under the new key is what makes the server switch.
	lab.relay->drop_control = 1;
	const net::SessionEstablished* const up = lab.establish(client, true, 1);

	ASSERT_TRUE(nullptr != up && client::DataTransport::udp == up->transport);
	ASSERT_TRUE(lab.exchange(client));
	const Ip4 ip = client.ip();
	std::uint32_t up_sent = 0;
	std::uint32_t up_got = 0;
	std::uint32_t down_sent = 0;
	std::uint32_t down_got = 0;
	bool in_order = true;
	bool sending = true;
	const auto take = [&in_order](int fd, std::uint32_t& got)
	{
		for (Bytes packet = take_packet(fd); !packet.empty(); packet = take_packet(fd))
		{
			const std::optional<std::uint32_t> number = number_of(packet);

			if (number && FIRST <= *number)
			{
				in_order = in_order && FIRST + got == *number;
				++got;
			}
		}
	};
	const auto step = [&]
	{
		if (sending && WINDOW > up_sent - up_got)
		{
			const Bytes packet = numbered(ip, INTERNET, FIRST + up_sent++);

			(void)::send(client.internet.get(), packet.data(), packet.size(), 0);
		}
		if (sending && WINDOW > down_sent - down_got)
		{
			const Bytes packet = numbered(INTERNET, ip, FIRST + down_sent++);

			(void)::send(lab.server->vpns0.get(), packet.data(), packet.size(), 0);
		}
		take(lab.server->vpns0.get(), up_got);
		take(client.internet.get(), down_got);
	};

	// Two rekeys: key 2 in both directions.
	ASSERT_TRUE(lab.run_until(
	    [&]
	    {
		    step();
		    return lab.relay->saw(true, true, 2) && lab.relay->saw(false, true, 2);
	    },
	    4 * WAIT_MS));
	sending = false;
	ASSERT_TRUE(lab.run_until(
	    [&]
	    {
		    step();
		    return up_sent == up_got && down_sent == down_got;
	    }));
	ASSERT_TRUE(in_order);
	ASSERT_TRUE(100 < up_sent && 100 < down_sent);
	ASSERT_TRUE(1 <= lab.relay->dropped);
	ASSERT_TRUE(lab.relay->saw(true, true, 1));
	ASSERT_TRUE(lab.relay->saw(false, true, 1)); // the server switched on data alone
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>());
}

TEST(udp_can_be_turned_on_and_off_during_a_session)
{
	Lab lab;
	Client& client = lab.add_client();
	const net::SessionEstablished* const up = lab.establish(client, false);

	ASSERT_TRUE(nullptr != up && client::DataTransport::tcp == up->transport);
	ASSERT_TRUE(lab.exchange(client));
	ASSERT_EQ(0U, lab.relay->tunnel_count(true));

	client.send(net::ApplySetting{ "tunnel.udp_enabled", "true" });
	ASSERT_TRUE(lab.run_until([&client] { return nullptr != client.event<net::TransportChanged>(); }));
	const auto* const result = client.event<net::SettingResult>();

	ASSERT_TRUE(nullptr != result && result->applied);
	ASSERT_TRUE(client::DataTransport::udp == client.event<net::TransportChanged>()->transport);
	ASSERT_EQ(std::string("udp_enabled"), client.event<net::TransportChanged>()->reason);
	ASSERT_TRUE(lab.exchange(client));
	ASSERT_TRUE(1 <= lab.relay->tunnel_count(true));
	ASSERT_TRUE(1 <= lab.relay->tunnel_count(false));

	client.send(net::ApplySetting{ "tunnel.udp_enabled", "false" });
	ASSERT_TRUE(lab.run_until(
	    [&client]
	    {
		    const auto* const changed = client.last<net::TransportChanged>();

		    return nullptr != changed && client::DataTransport::tcp == changed->transport;
	    }));
	ASSERT_EQ(std::string("udp_disabled"), client.last<net::TransportChanged>()->reason);
	lab.run_for(100); // UDP packets already sent arrive
	const std::size_t sent_up = lab.relay->tunnel_count(true);
	const std::size_t sent_down = lab.relay->tunnel_count(false);

	ASSERT_TRUE(lab.exchange(client));
	ASSERT_EQ(sent_up, lab.relay->tunnel_count(true));
	ASSERT_EQ(sent_down, lab.relay->tunnel_count(false));
}

TEST(a_server_without_udp_gives_a_tcp_session)
{
	ServerOptions options;

	options.test.no_udp = true;
	Lab lab(options);
	Client& client = lab.add_client();
	const net::SessionEstablished* const up = lab.establish(client, true);

	ASSERT_TRUE(nullptr != up && client::DataTransport::tcp == up->transport);
	ASSERT_TRUE(lab.exchange(client));
	ASSERT_EQ(0U, lab.relay->tunnel_count(true));
	ASSERT_EQ(0U, lab.relay->tunnel_count(false));
}

TEST(turning_udp_on_is_refused_by_a_server_without_udp)
{
	ServerOptions options;

	options.test.no_udp = true;
	Lab lab(options);
	Client& client = lab.add_client();

	ASSERT_TRUE(nullptr != lab.establish(client, false));
	client.send(net::ApplySetting{ "tunnel.udp_enabled", "true" });
	ASSERT_TRUE(lab.run_until([&client] { return nullptr != client.event<net::SettingResult>(); }));
	ASSERT_TRUE(!client.event<net::SettingResult>()->applied);
	ASSERT_TRUE(nullptr == client.event<net::TransportChanged>());
	ASSERT_TRUE(lab.exchange(client));
}

TEST(blocked_udp_falls_back_to_tcp)
{
	Lab lab;
	Client& client = lab.add_client();
	const net::SessionEstablished* const up = lab.establish(client, true);

	ASSERT_TRUE(nullptr != up && client::DataTransport::udp == up->transport);
	ASSERT_TRUE(lab.exchange(client));
	lab.relay->blocked = true;
	ASSERT_TRUE(lab.run_until([&client] { return nullptr != client.event<net::TransportChanged>(); },
	                          static_cast<int>(3 * DEAD_MS)));
	const auto* const changed = client.event<net::TransportChanged>();

	ASSERT_TRUE(client::DataTransport::tcp == changed->transport);
	ASSERT_TRUE(changed->reason.starts_with("fallback"));
	ASSERT_TRUE(lab.exchange(client));
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>());

	const std::vector<worker::SessionRow> rows = lab.sessions();

	ASSERT_EQ(1U, rows.size());
	ASSERT_TRUE(server::Transport::tcp == rows[0].transport);
}

TEST(a_second_client_with_the_same_key_replaces_the_first)
{
	Lab lab;
	Client& first = lab.add_client();
	Client& second = lab.add_client();

	ASSERT_TRUE(nullptr != lab.establish(first, false));
	ASSERT_TRUE(nullptr != lab.establish(second, false));
	ASSERT_TRUE(lab.run_until([&first] { return nullptr != first.event<net::ConnectionLost>(); }));
	ASSERT_TRUE(std::string::npos != first.event<net::ConnectionLost>()->reason.find("NORMAL"));
	ASSERT_TRUE(nullptr == second.event<net::ConnectionLost>());
	ASSERT_TRUE(lab.exchange(second));
	ASSERT_EQ(2U, lab.server->count<worker::SessionUp>());
	ASSERT_EQ(1U, lab.sessions().size());
}

TEST(stop_with_close_ends_the_server_session)
{
	Lab lab;
	Client& client = lab.add_client();

	ASSERT_TRUE(nullptr != lab.establish(client, true));
	client.send(net::Stop{ true, ctrl::Code::normal });
	ASSERT_TRUE(lab.run_until([&client] { return nullptr != client.event<net::Stopped>(); }));
	ASSERT_TRUE(lab.run_until([&lab] { return nullptr != lab.server->event<worker::SessionDown>(); }));
	ASSERT_TRUE(ctrl::Code::normal == lab.server->event<worker::SessionDown>()->reason);
	ASSERT_TRUE(lab.sessions().empty());
}

TEST(an_unknown_client_key_is_fatal)
{
	ServerOptions options;

	options.authorize = false;
	Lab lab(options);
	Client& client = lab.add_client();

	lab.connect(client, true);
	ASSERT_TRUE(lab.run_until([&client] { return nullptr != client.event<net::Fatal>(); }));
	ASSERT_TRUE(std::string::npos != client.event<net::Fatal>()->reason.find("AUTH_FAILED"));
	ASSERT_TRUE(nullptr == client.event<net::SessionEstablished>());
	ASSERT_EQ(0U, lab.server->count<worker::SessionUp>());
}
