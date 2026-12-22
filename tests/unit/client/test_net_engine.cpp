/**
 * @file test_net_engine.cpp
 * @brief The client's network thread against a fake server over loopback: login, host keys,
 *        transport choice, data, settings and STOP. Commands go through the real bridge.
 */
#include "tcp_util.hpp"
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/known_hosts.hpp"
#include "vpn/client/net_engine.hpp"
#include "vpn/framing.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/offload.hpp"
#include "vpn/unique_fd.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <cerrno>
#include <functional>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

using namespace vpn;
using namespace vpn::client;

namespace
{

using Bytes = std::vector<std::uint8_t>;

constexpr int WAIT_MS = 3000;
constexpr std::uint32_t SESSION_ID = 0x12340002;
constexpr TunConfig::Ip4 CLIENT_IP{ 10, 8, 0, 2 };

/** Keeps every log line. */
struct MemoryLogger final : public Logger
{
	std::vector<std::string> lines;

	[[nodiscard]] bool enabled(LogLevel /*level*/) const noexcept override
	{
		return true;
	}

	void write(LogLevel /*level*/, std::string_view message) noexcept override
	{
		try
		{
			lines.emplace_back(message);
		}
		catch (const std::bad_alloc&)
		{
			return;
		}
	}
};

/** @return Timings short enough for tests. */
NetTimings short_timings()
{
	NetTimings timings;

	timings.connect_ms = 1000;
	timings.handshake_ms = 400;
	timings.tun_config_ms = 400;
	timings.quiet_ms = 2000;
	timings.dead_ms = 4000;
	timings.probe_timeout_ms = 300;
	timings.switch_timeout_ms = 600;
	timings.rekey_timeout_ms = 1000;
	timings.tick_ms = 50;
	timings.linger_ms = 200;
	return timings;
}

/** @return A socket bound to a free port on 127.0.0.1. */
UniqueFd bound_socket(int type, sockaddr_in& address)
{
	UniqueFd fd(::socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	socklen_t size = sizeof(address);

	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	EXPECT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	EXPECT_EQ(0, ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size));
	return fd;
}

/** @return A frame: length, type, content. */
Bytes frame_of(std::uint8_t type, const Bytes& content)
{
	Bytes frame(FRAME_HEADER_SIZE + content.size());
	const auto length = static_cast<std::uint16_t>(content.size() + 1);

	frame[0] = static_cast<std::uint8_t>(length >> 8U);
	frame[1] = static_cast<std::uint8_t>(length & 0xFFU);
	frame[2] = type;
	std::ranges::copy(content, frame.begin() + FRAME_HEADER_SIZE);
	return frame;
}

/** @return A minimal IPv4 packet. */
Bytes ipv4(TunConfig::Ip4 source, std::uint8_t mark)
{
	Bytes packet(28, 0);

	packet[0] = 0x45;
	packet[3] = 28;
	std::ranges::copy(source, packet.begin() + 12);
	packet.back() = mark;
	return packet;
}

/** A server that the test drives by hand. It answers the usual requests by itself. */
struct FakeServer
{
	crypto::SecretKey seed;
	crypto::PublicKey key{};
	std::unique_ptr<TlsContext> context;
	sockaddr_in tcp_address{};
	UniqueFd listener = bound_socket(SOCK_STREAM, tcp_address);
	sockaddr_in udp_address{};
	UniqueFd udp = bound_socket(SOCK_DGRAM, udp_address);
	UniqueFd connection;
	std::unique_ptr<TlsSession> tls;
	TcpFramer framer;
	SessionKeys keys{ Role::server };
	PacketCodec codec{ keys };
	bool logged_in = false;
	bool eof = false;
	sockaddr_in client_udp{};
	std::vector<ctrl::Message> messages;
	std::vector<Bytes> packets;
	std::vector<ctrl::Message> udp_messages;
	std::vector<Bytes> udp_packets;

	bool speak_tls = true;
	bool refuse_login = false;
	bool answer_register = true;
	bool answer_probes = true;
	TunConfig config{ CLIENT_IP, TunConfig::PREFIX_LEN, SESSION_ID, 1400, {}, { { 9, 9, 9, 9 } } };
	std::optional<Hello> hello;
	std::function<bool()> first_answer; // sends something else than WELCOME when it returns true

	explicit FakeServer(proto::Version newest = proto::Version::v3)
	{
		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, crypto::ed25519_public(seed, key));
		context = TlsContext::create(TlsRole::server, seed, { .newest = newest });
		EXPECT_TRUE(nullptr != context);
		EXPECT_EQ(0, ::listen(listener.get(), 4));
	}

	void pump()
	{
		if (!connection)
		{
			const int fd = ::accept4(listener.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);

			if (0 > fd)
			{
				return;
			}
			connection.reset(fd);
			if (speak_tls)
			{
				tls = TlsSession::create(*context);
			}
		}
		std::array<std::uint8_t, 16384> bytes{};

		for (;;)
		{
			const ssize_t size = ::recv(connection.get(), bytes.data(), bytes.size(), 0);

			if (0 < size)
			{
				if (nullptr != tls)
				{
					(void)tls->feed({ bytes.data(), static_cast<std::size_t>(size) });
				}
				continue;
			}
			eof = eof || 0 == size || (EAGAIN != errno && EWOULDBLOCK != errno);
			break;
		}
		if (nullptr == tls)
		{
			return;
		}
		if (TlsState::handshake == tls->state() && Err::ok == tls->handshake())
		{
			login();
		}
		std::size_t got = 0;

		while (TlsState::open == tls->state() && Err::ok == tls->read(bytes, got))
		{
			std::span<std::uint8_t> input(bytes.data(), got);
			Frame frame;

			while (Err::ok == framer.next(input, frame))
			{
				if (proto::FRAME_DATA == frame.type)
				{
					packets.emplace_back(frame.content.begin(), frame.content.end());
					continue;
				}
				ctrl::Message message;

				ASSERT_EQ(Err::ok, ctrl::decode(frame.content, message, *tls->version()));
				on_message(message);
			}
		}
		pump_udp();
		flush();
	}

	void login()
	{
		logged_in = true;
		if (refuse_login)
		{
			send({ 0, ctrl::Error{ ctrl::Code::auth_failed, {} } });
			send({ 0, ctrl::Close{ ctrl::Code::auth_failed } });
			return;
		}
		crypto::SecretKey secret;

		ASSERT_EQ(Err::ok, tls->take_udp_secret(secret));
		ASSERT_EQ(Err::ok, keys.install_initial(secret));
		if (proto::Version::v2 == tls->version())
		{
			send({ 0, config });
		}
	}

	/** @return WELCOME for the client's HELLO. */
	Welcome welcome()
	{
		Welcome answer;

		EXPECT_TRUE(hello && Err::ok == choose(*hello, answer));
		EXPECT_EQ(Err::ok, add_reserved(answer));
		answer.software_version = "7.8.9";
		answer.tunnel = config;
		return answer;
	}

	void on_hello(const ctrl::Message& message)
	{
		ASSERT_EQ(1U, messages.size()); // the first message, and the only one
		ASSERT_EQ(0U, message.request_id);
		hello = std::get<Hello>(message.body);
		if (!refuse_login && (!first_answer || !first_answer()))
		{
			send({ 0, welcome() });
		}
	}

	/** @brief Sends a control message of raw bytes. */
	void send_raw(const char* hex)
	{
		ASSERT_EQ(Err::ok, tls->write(frame_of(proto::FRAME_CONTROL, test::from_hex(hex))));
		flush();
	}

	void on_message(const ctrl::Message& message)
	{
		messages.push_back(message);
		if (std::holds_alternative<Hello>(message.body))
		{
			on_hello(message);
		}
		else if (std::holds_alternative<ctrl::Heartbeat>(message.body))
		{
			send({ message.request_id, ctrl::Pong{} });
		}
		else if (std::holds_alternative<ctrl::UdpRegister>(message.body))
		{
			if (answer_register)
			{
				send({ message.request_id, ctrl::UdpRegisterAck{} });
			}
			else
			{
				send({ message.request_id, ctrl::Error{ ctrl::Code::udp_unavailable, {} } });
			}
		}
	}

	void pump_udp()
	{
		for (;;)
		{
			PacketBuffer buffer;
			socklen_t size = sizeof(client_udp);
			const std::span<std::uint8_t> room = buffer.tailroom();
			const ssize_t got = ::recvfrom(udp.get(), room.data(), room.size(), 0,
			                               reinterpret_cast<sockaddr*>(&client_udp), &size);
			std::uint32_t id = 0;
			PacketKind kind = PacketKind::tunnel;

			if (0 >= got)
			{
				return;
			}
			(void)buffer.append(static_cast<std::size_t>(got));
			if (Err::ok != pull_session_id(buffer, id) || config.session_id != id ||
			    Err::ok != codec.open(buffer, 0, kind))
			{
				continue;
			}
			if (PacketKind::tunnel == kind)
			{
				udp_packets.emplace_back(buffer.data().begin(), buffer.data().end());
				continue;
			}
			ctrl::Message message;

			ASSERT_EQ(Err::ok, ctrl::decode(buffer.data(), message));
			udp_messages.push_back(message);
			if (answer_probes)
			{
				if (const auto* const probe = std::get_if<ctrl::UdpProbe>(&message.body))
				{
					Bytes pong;

					ASSERT_EQ(Err::ok,
					          ctrl::encode({ message.request_id, ctrl::UdpProbePong{ probe->nonce } },
					                       pong));
					send_udp(PacketKind::control, pong);
				}
			}
		}
	}

	void send(const ctrl::Message& message)
	{
		Bytes encoded;

		ASSERT_EQ(Err::ok, ctrl::encode(message, encoded));
		ASSERT_EQ(Err::ok, tls->write(frame_of(proto::FRAME_CONTROL, encoded)));
		flush();
	}

	void send_packet(const Bytes& packet)
	{
		ASSERT_EQ(Err::ok, tls->write(frame_of(proto::FRAME_DATA, packet)));
		flush();
	}

	void send_udp(PacketKind kind, const Bytes& plain)
	{
		PacketBuffer buffer;

		std::ranges::copy(plain, buffer.append(plain.size()));
		ASSERT_EQ(Err::ok, codec.seal(buffer, kind));
		ASSERT_EQ(Err::ok, push_session_id(buffer, config.session_id));
		ASSERT_EQ(static_cast<ssize_t>(buffer.data().size()),
		          ::sendto(udp.get(), buffer.data().data(), buffer.data().size(), 0,
		                   reinterpret_cast<const sockaddr*>(&client_udp), sizeof(client_udp)));
	}

	void flush()
	{
		if (nullptr == tls || !connection)
		{
			return;
		}
		Bytes output;

		tls->take_output(output);
		if (!output.empty())
		{
			(void)::send(connection.get(), output.data(), output.size(), MSG_NOSIGNAL);
		}
	}

	/** @return The first message of a type, or nullptr. */
	[[nodiscard]] const ctrl::Message* find(ctrl::Type type) const
	{
		const auto found = std::ranges::find_if(messages, [type](const ctrl::Message& message)
		                                        { return type == ctrl::type_of(message.body); });

		return (messages.end() == found) ? nullptr : &*found;
	}
};

/** The network thread's engine, run on the test's thread, and main's end of the bridge. */
struct Client
{
	loop::EventLoop loop;
	MemoryLogger logger;
	NetBridge bridge;
	test::TempDir dir;
	std::string key_path = dir.file("client_key");
	std::unique_ptr<NetEngine> engine;
	std::vector<net::Event> events;
	UniqueFd tun;      // the engine's end
	UniqueFd internet; // the kernel's end of the fake tun0

	Client()
	{
		crypto::SecretKey seed;

		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, keyfile::save_seed(key_path, seed, false));
		engine = std::make_unique<NetEngine>(loop, bridge, logger, short_timings());
		EXPECT_EQ(Err::ok, engine->start());
		EXPECT_EQ(Err::ok, bridge.events.attach(loop, [this](net::Event event)
		                                        { events.push_back(std::move(event)); }));
		std::array<int, 2> ends{};

		EXPECT_EQ(0, ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
		                          ends.data()));
		tun.reset(ends[0]);
		internet.reset(ends[1]);
	}

	/** @brief Ends the engine and lets the loop finish its handles. */
	~Client()
	{
		bridge.events.detach();
		engine.reset();
		while (0 != uv_run(loop.get(), UV_RUN_DEFAULT))
		{
		}
	}

	Client(const Client&) = delete;
	Client& operator=(const Client&) = delete;

	void connect(const FakeServer& server, const std::optional<crypto::PublicKey>& host_key,
	             bool udp)
	{
		net::Connect command;

		command.settings.server_ip = { 127, 0, 0, 1 };
		command.settings.tcp_port = ntohs(server.tcp_address.sin_port);
		command.settings.udp_port = ntohs(server.udp_address.sin_port);
		command.settings.udp_enabled = udp;
		command.settings.client_key = key_path;
		command.key_owner = ::getuid();
		command.host_key = host_key;
		ASSERT_EQ(Err::ok, bridge.commands.send(std::move(command)));
	}

	void send(net::Command command)
	{
		ASSERT_EQ(Err::ok, bridge.commands.send(std::move(command)));
	}

	/** @brief Runs the loop and the server until `done` or WAIT_MS. @return done(). */
	bool run_until(const std::function<bool()>& done, FakeServer* server)
	{
		for (int waited = 0; WAIT_MS > waited; ++waited)
		{
			(void)uv_run(loop.get(), UV_RUN_NOWAIT);
			if (nullptr != server)
			{
				server->pump();
			}
			if (done())
			{
				return true;
			}
			(void)::poll(nullptr, 0, 1);
		}
		return false;
	}

	/** @brief Lets both sides handle what is in flight. */
	void settle(FakeServer& server)
	{
		int rounds = 0;

		(void)run_until([&rounds] { return 50 <= ++rounds; }, &server);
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

	/** @brief Runs until an event of a kind. @return It, or nullptr. */
	template <class Kind>
	const Kind* wait_for(FakeServer* server)
	{
		(void)run_until([this] { return nullptr != event<Kind>(); }, server);
		return event<Kind>();
	}

	/** @brief Connects and waits for SESSION_ESTABLISHED. */
	const net::SessionEstablished* establish(FakeServer& server, bool udp)
	{
		connect(server, server.key, udp);
		return wait_for<net::SessionEstablished>(&server);
	}

	/** @brief Waits for a packet on the fake tun0. @return It, or nothing. */
	/**
	 * @brief Reads tun0 with offloads until @p count segments came out.
	 * @param messages Set to how many writes they came in.
	 * @return The segments, in order, as the kernel would cut joined writes.
	 */
	std::vector<Bytes> tun_segments(FakeServer& server, std::size_t count, std::size_t& messages)
	{
		std::vector<Bytes> segments;

		messages = 0;
		(void)run_until(
		    [&]
		    {
			    Bytes message(offload::VNET_HEADER_SIZE + offload::MAX_SUPER_READ);
			    const ssize_t size = ::recv(internet.get(), message.data(), message.size(), 0);

			    if (static_cast<ssize_t>(offload::VNET_HEADER_SIZE) >= size)
			    {
				    return false;
			    }
			    message.resize(static_cast<std::size_t>(size));
			    ++messages;
			    const auto header =
			        offload::VnetHeader::read(std::span(message).first<offload::VNET_HEADER_SIZE>());
			    const std::span<const std::uint8_t> packet =
			        std::span(message).subspan(offload::VNET_HEADER_SIZE);

			    if (offload::VnetHeader::GSO_NONE == header.gso_type)
			    {
				    segments.emplace_back(packet.begin(), packet.end());
				    return count <= segments.size();
			    }
			    offload::GsoSplitter splitter;
			    std::array<std::uint8_t, 2048> room{};

			    EXPECT_EQ(Err::ok, splitter.start(header, packet));
			    for (std::size_t got = 0; 0 != (got = splitter.next(room));)
			    {
				    segments.emplace_back(room.begin(), room.begin() + static_cast<std::ptrdiff_t>(got));
			    }
			    return count <= segments.size();
		    },
		    &server);
		return segments;
	}

	Bytes tun_packet(FakeServer& server)
	{
		Bytes packet(4096);
		ssize_t size = -1;

		(void)run_until(
		    [&]
		    {
			    size = ::recv(internet.get(), packet.data(), packet.size(), 0);
			    return 0 < size;
		    },
		    &server);
		packet.resize((0 < size) ? static_cast<std::size_t>(size) : 0);
		return packet;
	}
};

} // namespace

TEST(a_tcp_session_is_established)
{
	FakeServer server;
	Client client;
	const net::SessionEstablished* const up = client.establish(server, false);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(server.config == up->config);
	ASSERT_TRUE(DataTransport::tcp == up->transport);
	ASSERT_TRUE(nullptr == server.find(ctrl::Type::udp_register));
	ASSERT_TRUE(proto::Version::v3 == up->server.protocol);
	ASSERT_EQ(std::string("7.8.9"), up->server.software_version);
	ASSERT_EQ(software_version(), std::string_view(server.hello->software_version));
}

TEST(a_version_2_server_gets_no_hello)
{
	FakeServer server(proto::Version::v2);
	Client client;
	const net::SessionEstablished* const up = client.establish(server, true);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(server.config == up->config);
	ASSERT_TRUE(DataTransport::udp == up->transport);
	ASSERT_TRUE(proto::Version::v2 == up->server.protocol);
	ASSERT_EQ(std::string(), up->server.software_version);
	ASSERT_TRUE(!server.hello);
	server.send_raw("20000000000000"); // unknown in version 2: a protocol error
	ASSERT_TRUE(nullptr != client.wait_for<net::ConnectionLost>(&server));
}

TEST(only_a_proper_welcome_opens_a_session)
{
	// Every wrong answer to HELLO loses the connection. The client then tells the server why,
	// unless the server ended the session.
	const auto refused_with = [](const std::function<void(FakeServer&)>& answer)
	{
		FakeServer server;
		Client client;

		server.first_answer = [&]
		{
			answer(server);
			return true;
		};
		client.connect(server, server.key, false);
		EXPECT_TRUE(nullptr != client.wait_for<net::ConnectionLost>(&server));
		client.settle(server);
		EXPECT_TRUE(nullptr == client.event<net::SessionEstablished>());
		EXPECT_TRUE(nullptr == client.event<net::Fatal>());
		const ctrl::Message* const error = server.find(ctrl::Type::error);

		EXPECT_TRUE((nullptr == error) == (nullptr == server.find(ctrl::Type::close)));
		return (nullptr == error) ? ctrl::Code::normal : std::get<ctrl::Error>(error->body).code;
	};
	using enum ctrl::Code;

	ASSERT_TRUE(protocol_error == refused_with(
	                                  [](FakeServer& s)
	                                  {
		                                  Welcome wrong = s.welcome();

		                                  wrong.features = 1; // never offered
		                                  s.send({ 0, wrong });
	                                  }));
	ASSERT_TRUE(protocol_error == refused_with([](FakeServer& s) { s.send({ 1, s.welcome() }); }));
	ASSERT_TRUE(protocol_error == refused_with([](FakeServer& s) { s.send({ 0, ctrl::Pong{} }); }));
	ASSERT_TRUE(protocol_error ==
	            refused_with([](FakeServer& s) { s.send_packet(ipv4(CLIENT_IP, 1)); }));
	ASSERT_TRUE(protocol_error == refused_with([](FakeServer& s) { s.send({ 0, s.config }); }));
	ASSERT_TRUE(protocol_error ==
	            refused_with([](FakeServer& s) { s.send_raw("20000000000000"); }));
	ASSERT_TRUE(unsupported ==
	            refused_with([](FakeServer& s) { s.send_raw("1100000000000490010000"); }));
	ASSERT_TRUE(normal == refused_with([](FakeServer& s)
	                                   { s.send({ 0, ctrl::Error{ unsupported, {} } }); }));
}

TEST(a_missing_welcome_times_out)
{
	FakeServer server;
	Client client;

	server.first_answer = [] { return true; };
	client.connect(server, server.key, false);
	const net::ConnectionLost* const lost = client.wait_for<net::ConnectionLost>(&server);

	ASSERT_TRUE(nullptr != lost);
	ASSERT_EQ(std::string("no WELCOME from the server"), lost->reason);
}

TEST(unknown_messages_are_ignored_in_version_3)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	server.send_raw("20000000000000");
	server.send_raw("20000000070000");
	client.settle(server);
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>());
	server.send({ 0, server.welcome() }); // a second WELCOME isn't unknown
	ASSERT_TRUE(nullptr != client.wait_for<net::ConnectionLost>(&server));
}

TEST(a_udp_session_is_established)
{
	FakeServer server;
	Client client;
	const net::SessionEstablished* const up = client.establish(server, true);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(DataTransport::udp == up->transport);
	ASSERT_TRUE(nullptr != server.find(ctrl::Type::udp_register));
	ASSERT_EQ(1U, server.udp_messages.size());
}

TEST(blocked_udp_falls_back_to_tcp_at_connect)
{
	FakeServer server;
	Client client;

	server.answer_probes = false;
	const net::SessionEstablished* const up = client.establish(server, true);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(DataTransport::tcp == up->transport);
	ASSERT_TRUE(client.run_until([&] { return nullptr != server.find(ctrl::Type::fallback_notice); },
	                             &server));
}

TEST(a_server_without_udp_gives_a_tcp_session)
{
	FakeServer server;
	Client client;

	server.answer_register = false;
	const net::SessionEstablished* const up = client.establish(server, true);

	ASSERT_TRUE(nullptr != up);
	ASSERT_TRUE(DataTransport::tcp == up->transport);
	ASSERT_TRUE(server.udp_messages.empty());
}

TEST(an_unknown_server_asks_for_its_fingerprint)
{
	FakeServer server;
	Client client;

	client.connect(server, std::nullopt, true);
	const auto* const request = client.wait_for<net::FingerprintRequest>(&server);

	ASSERT_TRUE(nullptr != request);
	ASSERT_TRUE(server.key == request->server_pub);
	ASSERT_TRUE((TunConfig::Ip4{ 127, 0, 0, 1 }) == request->server_ip);
	ASSERT_TRUE(!server.logged_in); // the client never showed its certificate
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>());

	// After the user accepts, main connects again.
	client.connect(server, server.key, false);
	server.connection.reset();
	server.tls.reset();
	server.framer = TcpFramer{};
	ASSERT_TRUE(nullptr != client.wait_for<net::SessionEstablished>(&server));
}

TEST(a_changed_host_key_is_fatal)
{
	FakeServer server;
	Client client;
	crypto::PublicKey other = server.key;

	other[0] ^= 1U;
	client.connect(server, other, false);
	const auto* const fatal = client.wait_for<net::Fatal>(&server);

	ASSERT_TRUE(nullptr != fatal);
	ASSERT_EQ(client::host_key_changed_text(TunConfig::Ip4{ 127, 0, 0, 1 }, other, server.key),
	          fatal->reason);
	ASSERT_TRUE(!server.logged_in);
}

TEST(auth_failed_is_fatal)
{
	FakeServer server;
	Client client;

	server.refuse_login = true;
	client.connect(server, server.key, false);
	const auto* const fatal = client.wait_for<net::Fatal>(&server);

	ASSERT_TRUE(nullptr != fatal);
	ASSERT_TRUE(fatal->reason.starts_with("AUTH_FAILED"));
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>());
}

TEST(no_server_means_connection_lost)
{
	Client client;
	std::uint16_t port = 0;

	{
		FakeServer gone;

		port = ntohs(gone.tcp_address.sin_port);
	}
	net::Connect command;

	command.settings.server_ip = { 127, 0, 0, 1 };
	command.settings.tcp_port = port;
	command.settings.client_key = client.key_path;
	command.key_owner = ::getuid();
	client.send(std::move(command));
	ASSERT_TRUE(nullptr != client.wait_for<net::ConnectionLost>(nullptr));
}

TEST(a_silent_server_times_out)
{
	FakeServer server;
	Client client;

	server.speak_tls = false;
	client.connect(server, server.key, false);
	const auto* const lost = client.wait_for<net::ConnectionLost>(&server);

	ASSERT_TRUE(nullptr != lost);
	ASSERT_TRUE(std::string::npos != lost->reason.find("timed out"));
}

TEST(a_bad_client_key_is_fatal)
{
	FakeServer server;
	Client client;

	test::write_text(client.key_path, "not a key\n");
	client.connect(server, server.key, false);
	ASSERT_TRUE(nullptr != client.wait_for<net::Fatal>(&server));
}

TEST(data_flows_over_tcp_after_start_data)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	server.send_packet(ipv4({ 1, 1, 1, 1 }, 1)); // before START_DATA: dropped
	client.settle(server);
	client.send(net::StartData{ client.tun.get() });
	client.settle(server);

	const Bytes out = ipv4(CLIENT_IP, 2);

	ASSERT_EQ(static_cast<ssize_t>(out.size()), ::send(client.internet.get(), out.data(), out.size(), 0));
	ASSERT_TRUE(client.run_until([&] { return !server.packets.empty(); }, &server));
	ASSERT_TRUE(out == server.packets[0]);

	const Bytes in = ipv4({ 1, 1, 1, 1 }, 3);

	server.send_packet(in);
	ASSERT_TRUE(in == client.tun_packet(server));

	client.send(net::QueryStats{ 9 });
	const auto* const stats = client.wait_for<net::Stats>(&server);

	ASSERT_TRUE(nullptr != stats);
	ASSERT_EQ(9U, stats->query);
	ASSERT_EQ(1U, stats->counters.rx_packets);
	ASSERT_EQ(1U, stats->counters.tx_packets);
	ASSERT_EQ(1U, stats->counters.dropped); // the packet before START_DATA
	ASSERT_EQ(in.size(), stats->counters.rx_bytes);
	ASSERT_EQ(out.size(), stats->counters.tx_bytes);
}

TEST(data_flows_over_udp)
{
	FakeServer server;
	Client client;
	const net::SessionEstablished* const up = client.establish(server, true);

	ASSERT_TRUE(nullptr != up && DataTransport::udp == up->transport);
	client.send(net::StartData{ client.tun.get() });
	const Bytes out = ipv4(CLIENT_IP, 4);

	ASSERT_TRUE(client.run_until(
	    [&]
	    {
		    // START_DATA may still be on its way: send until a packet arrives.
		    (void)::send(client.internet.get(), out.data(), out.size(), 0);
		    return !server.udp_packets.empty();
	    },
	    &server));
	ASSERT_TRUE(out == server.udp_packets[0]);
	ASSERT_TRUE(server.packets.empty()); // nothing went over TCP

	const Bytes in = ipv4({ 1, 1, 1, 1 }, 5);

	server.send_udp(PacketKind::tunnel, in);
	ASSERT_TRUE(in == client.tun_packet(server));
}

TEST(close_from_the_server_means_connection_lost)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	server.send({ 0, ctrl::Close{ ctrl::Code::shutdown } });
	const auto* const lost = client.wait_for<net::ConnectionLost>(&server);

	ASSERT_TRUE(nullptr != lost);
	client.send(net::Stop{ false, ctrl::Code::normal });
	ASSERT_TRUE(nullptr != client.wait_for<net::Stopped>(&server));
}

TEST(stop_sends_close_and_answers_stopped)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	client.send(net::Stop{ true, ctrl::Code::shutdown });
	ASSERT_TRUE(nullptr != client.wait_for<net::Stopped>(&server));
	ASSERT_TRUE(client.run_until([&] { return nullptr != server.find(ctrl::Type::close); }, &server));
	ASSERT_TRUE(ctrl::Code::shutdown ==
	            std::get<ctrl::Close>(server.find(ctrl::Type::close)->body).reason);
	ASSERT_TRUE(client.run_until([&] { return server.eof; }, &server));
}

TEST(the_udp_setting_switches_a_running_session)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	client.send(net::ApplySetting{ "tunnel.udp_enabled", "true" });
	const auto* const on = client.wait_for<net::SettingResult>(&server);

	ASSERT_TRUE(nullptr != on);
	ASSERT_TRUE(on->applied);
	ASSERT_EQ(std::string("tunnel.udp_enabled"), on->key);
	ASSERT_EQ(1U, server.udp_messages.size());
	const auto* const to_udp = client.wait_for<net::TransportChanged>(&server);

	ASSERT_TRUE(nullptr != to_udp && DataTransport::udp == to_udp->transport);
	ASSERT_EQ(std::string("udp_enabled"), to_udp->reason);

	client.events.clear();
	client.send(net::ApplySetting{ "tunnel.udp_enabled", "false" });
	const auto* const off = client.wait_for<net::SettingResult>(&server);

	ASSERT_TRUE(nullptr != off && off->applied);
	const auto* const to_tcp = client.wait_for<net::TransportChanged>(&server);

	ASSERT_TRUE(nullptr != to_tcp && DataTransport::tcp == to_tcp->transport);
	ASSERT_EQ(std::string("udp_disabled"), to_tcp->reason);
	ASSERT_TRUE(client.run_until([&] { return nullptr != server.find(ctrl::Type::fallback_notice); },
	                             &server));
	ASSERT_EQ(0U, std::get<ctrl::FallbackNotice>(server.find(ctrl::Type::fallback_notice)->body).reason);
}

TEST(a_refused_udp_setting_is_reported)
{
	FakeServer server;
	Client client;

	server.answer_register = false;
	ASSERT_TRUE(nullptr != client.establish(server, false));
	client.send(net::ApplySetting{ "tunnel.udp_enabled", "true" });
	const auto* const result = client.wait_for<net::SettingResult>(&server);

	ASSERT_TRUE(nullptr != result);
	ASSERT_TRUE(!result->applied);
	ASSERT_TRUE(!result->reason.empty());
}

TEST(an_invalid_setting_value_is_refused)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	client.send(net::ApplySetting{ "tunnel.udp_enabled", "perhaps" });
	const auto* const result = client.wait_for<net::SettingResult>(&server);

	ASSERT_TRUE(nullptr != result);
	ASSERT_TRUE(!result->applied);
	ASSERT_TRUE(nullptr == server.find(ctrl::Type::udp_register));
}

TEST(a_quiet_server_gets_a_heartbeat)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	ASSERT_TRUE(client.run_until([&] { return nullptr != server.find(ctrl::Type::heartbeat); },
	                             &server));
	ASSERT_TRUE(nullptr == client.event<net::ConnectionLost>()); // the PONG kept it alive
}

namespace
{

/** @return Consecutive TCP segments of one flow from the client's address (tests/tcp_util.hpp). */
std::vector<Bytes> tcp_run(std::size_t count)
{
	std::vector<Bytes> segments;

	for (std::size_t i = 0; count > i; ++i)
	{
		segments.push_back(test::tcp::segment({ .sequence = static_cast<std::uint32_t>(1000 + i * 1000),
		                                        .id = static_cast<std::uint16_t>(7 + i),
		                                        .fill = static_cast<std::uint8_t>(i * 1000) }));
	}
	return segments;
}

/** @return @p packet after a virtio-net header for a super-packet of 1000-byte segments. */
Bytes super_packet_of(const Bytes& packet)
{
	Bytes message(offload::VNET_HEADER_SIZE + packet.size());

	offload::VnetHeader{ 0, offload::VnetHeader::GSO_TCPV4, 52, 1000, 20, 16 }.write(
	    std::span(message).first<offload::VNET_HEADER_SIZE>());
	std::ranges::copy(packet, message.begin() + offload::VNET_HEADER_SIZE);
	return message;
}

} // namespace

TEST(tun0_offloads_work_both_ways_over_tcp)
{
	FakeServer server;
	Client client;

	ASSERT_TRUE(nullptr != client.establish(server, false));
	client.send(net::StartData{ client.tun.get(), true });
	client.settle(server);

	// Up: a 3000-byte super-packet from the kernel reaches the server as 3 segments.
	const Bytes super = super_packet_of(test::tcp::segment({ .payload = 3000 }));
	ASSERT_EQ(static_cast<ssize_t>(super.size()),
	          ::send(client.internet.get(), super.data(), super.size(), 0));
	ASSERT_TRUE(client.run_until([&] { return 3 <= server.packets.size(); }, &server));
	ASSERT_TRUE(tcp_run(3) == server.packets);

	// Down: 3 segments in one TCP read reach tun0 in one write.
	for (const Bytes& segment : tcp_run(3))
	{
		ASSERT_EQ(Err::ok, server.tls->write(frame_of(proto::FRAME_DATA, segment)));
	}
	server.flush();
	std::size_t messages = 0;
	ASSERT_TRUE(tcp_run(3) == client.tun_segments(server, 3, messages));
	ASSERT_EQ(1U, messages);
}

TEST(tun0_offloads_work_both_ways_over_udp)
{
	FakeServer server;
	Client client;
	const net::SessionEstablished* const up = client.establish(server, true);

	ASSERT_TRUE(nullptr != up && DataTransport::udp == up->transport);
	client.send(net::StartData{ client.tun.get(), true });
	client.settle(server);

	const Bytes super = super_packet_of(test::tcp::segment({ .payload = 3000 }));
	ASSERT_EQ(static_cast<ssize_t>(super.size()),
	          ::send(client.internet.get(), super.data(), super.size(), 0));
	ASSERT_TRUE(client.run_until([&] { return 3 <= server.udp_packets.size(); }, &server));
	ASSERT_TRUE(tcp_run(3) == server.udp_packets);

	// Datagrams of one read are joined; how many arrive in one read is up to the kernel.
	for (const Bytes& segment : tcp_run(3))
	{
		server.send_udp(PacketKind::tunnel, segment);
	}
	std::size_t messages = 0;
	ASSERT_TRUE(tcp_run(3) == client.tun_segments(server, 3, messages));
	ASSERT_TRUE(1 <= messages && 3 >= messages);
}
