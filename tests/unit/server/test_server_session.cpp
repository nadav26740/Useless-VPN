/**
 * @file test_server_session.cpp
 * @brief One worker with a real TCP listener and TLS clients over loopback: Acceptor,
 *        ServerSession, SessionControl and Sweeper together.
 */
#include "test_util.hpp"
#include "unit/server/data_path_fixture.hpp"
#include "vpn/server/acceptor.hpp"
#include "vpn/server/server_session.hpp"
#include "vpn/server/session_control.hpp"
#include "vpn/server/sweeper.hpp"
#include "vpn/version.hpp"

#include <cerrno>
#include <fcntl.h>
#include <functional>
#include <initializer_list>
#include <string>
#include <utility>

using namespace vpn;
using namespace vpn::test;

namespace
{

constexpr std::array<std::uint8_t, 16> SUBNET6{ 0xFD, 0, 0, 8 };
constexpr TunConfig::Ip4 CLIENT_IP{ 10, 8, 0, 2 };
constexpr std::uint8_t CLIENT_SLOT = 2;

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

/** @brief A listening TCP socket on 127.0.0.1 with a free port. */
UniqueFd tcp_listener(sockaddr_in& address)
{
	UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	socklen_t size = sizeof(address);

	address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	EXPECT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	EXPECT_EQ(0, ::listen(fd.get(), 16));
	EXPECT_EQ(0, ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size));
	return fd;
}

/** @brief Fills a seed with one byte, so two clients can share a key. */
void fill_seed(crypto::SecretKey& seed, std::uint8_t byte)
{
	std::ranges::fill(seed.span(), byte);
}

/** A client: a TCP connection that speaks TLS and frames, or nothing at all. */
struct Peer
{
	crypto::SecretKey seed;
	crypto::PublicKey key{};
	std::unique_ptr<TlsContext> context;
	std::unique_ptr<TlsSession> tls;
	UniqueFd fd;
	TcpFramer framer;
	std::vector<ctrl::Message> messages;
	std::vector<Bytes> packets;
	bool eof = false;
	std::optional<Hello> hello; // sent when TLS is up; nothing: never
	bool hello_sent = false;

	/**
	 * @param server The worker's listener.
	 * @param host_key The worker's key.
	 * @param seed_byte Fills the client's seed.
	 * @param speak_tls false: connect and send nothing.
	 * @param newest The newest protocol version the client knows.
	 */
	Peer(const sockaddr_in& server, const crypto::PublicKey& host_key, std::uint8_t seed_byte,
	     bool speak_tls = true, proto::Version newest = proto::Version::v3)
	{
		hello = own_hello("1.2.3");
		ASSERT_EQ(Err::ok, add_reserved(*hello));
		fill_seed(seed, seed_byte);
		ASSERT_EQ(Err::ok, crypto::ed25519_public(seed, key));
		fd.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
		ASSERT_EQ(0, ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&server), sizeof(server)));
		ASSERT_EQ(0, ::fcntl(fd.get(), F_SETFL, O_NONBLOCK));
		if (!speak_tls)
		{
			return;
		}
		context = TlsContext::create(TlsRole::client, seed, { .newest = newest });
		ASSERT_TRUE(nullptr != context);
		tls = TlsSession::create(*context, host_key);
		ASSERT_TRUE(nullptr != tls);
		ASSERT_EQ(Err::again, tls->handshake());
		flush();
	}

	/** @brief Sends the TLS output. */
	void flush()
	{
		Bytes output;

		tls->take_output(output);
		for (std::size_t sent = 0; output.size() > sent;)
		{
			const ssize_t size =
			    ::send(fd.get(), output.data() + sent, output.size() - sent, MSG_NOSIGNAL);

			if (0 >= size)
			{
				return; // the server closed
			}
			sent += static_cast<std::size_t>(size);
		}
	}

	/** @brief Reads what arrived, continues the handshake and collects frames. */
	void pump()
	{
		std::array<std::uint8_t, 16384> bytes{};

		for (;;)
		{
			const ssize_t size = ::recv(fd.get(), bytes.data(), bytes.size(), 0);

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
		if (TlsState::handshake == tls->state())
		{
			(void)tls->handshake();
		}
		if (TlsState::open == tls->state() && proto::Version::v3 == tls->version() && hello &&
		    !hello_sent)
		{
			hello_sent = true;
			send({ 0, *hello });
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
				messages.push_back(std::move(message));
			}
		}
		flush();
	}

	/** @brief Sends one frame. */
	void send_frame(std::uint8_t type, const Bytes& content)
	{
		Bytes frame(FRAME_HEADER_SIZE + content.size());
		const auto length = static_cast<std::uint16_t>(content.size() + 1);

		frame[0] = static_cast<std::uint8_t>(length >> 8U);
		frame[1] = static_cast<std::uint8_t>(length & 0xFFU);
		frame[2] = type;
		std::ranges::copy(content, frame.begin() + FRAME_HEADER_SIZE);
		ASSERT_EQ(Err::ok, tls->write(frame));
		flush();
	}

	/** @brief Sends a control message. */
	void send(const ctrl::Message& message)
	{
		Bytes encoded;

		ASSERT_EQ(Err::ok, ctrl::encode(message, encoded));
		send_frame(proto::FRAME_CONTROL, encoded);
	}

	/** @return The first message of a type, or nullptr. */
	[[nodiscard]] const ctrl::Message* find(ctrl::Type type) const
	{
		const auto found = std::ranges::find_if(messages, [type](const ctrl::Message& message)
		                                        { return type == ctrl::type_of(message.body); });

		return (messages.end() == found) ? nullptr : &*found;
	}

	/** @return The WELCOME, or nullptr. */
	[[nodiscard]] const Welcome* welcome() const
	{
		const ctrl::Message* const message = find(ctrl::Type::welcome);

		return (nullptr == message) ? nullptr : std::get_if<Welcome>(&message->body);
	}

	/** @return The settings in TUN_CONFIG or WELCOME, or nullptr. */
	[[nodiscard]] const TunConfig* config() const
	{
		const ctrl::Message* const message = find(ctrl::Type::tun_config);

		if (nullptr != message)
		{
			return std::get_if<TunConfig>(&message->body);
		}
		return (nullptr == welcome()) ? nullptr : &welcome()->tunnel;
	}

	/** @return Whether the session ended with `ERROR <code>` (request_id 0), then `CLOSE <code>`. */
	[[nodiscard]] bool refused_with(ctrl::Code code) const
	{
		const ctrl::Message* const error = find(ctrl::Type::error);
		const ctrl::Message* const close = find(ctrl::Type::close);

		return nullptr != error && nullptr != close && 0 == error->request_id &&
		       code == std::get<ctrl::Error>(error->body).code &&
		       code == std::get<ctrl::Close>(close->body).reason && error < close;
	}

	/** @return Whether the session ended with only `CLOSE <code>`. */
	[[nodiscard]] bool closed_with(ctrl::Code code) const
	{
		const ctrl::Message* const close = find(ctrl::Type::close);

		return nullptr == find(ctrl::Type::error) && nullptr != close &&
		       code == std::get<ctrl::Close>(close->body).reason;
	}

	/** @return The reply to a request, or nullptr. */
	[[nodiscard]] const ctrl::Message* reply(std::uint32_t request_id, ctrl::Type type) const
	{
		const auto found = std::ranges::find_if(
		    messages, [request_id, type](const ctrl::Message& message)
		    { return request_id == message.request_id && type == ctrl::type_of(message.body); });

		return (messages.end() == found) ? nullptr : &*found;
	}
};

/** Worker 0 with a listener, a fake vpns0 and a UDP socket. */
struct Worker
{
	loop::EventLoop loop;
	MemoryLogger logger;
	BufferPool pool{ 128 };
	server::SessionTable table{};
	server::SessionRegistry registry;
	sockaddr_in udp_address{};
	UniqueFd udp = udp_socket(udp_address);
	UniqueFd tun;
	UniqueFd internet;
	crypto::SecretKey host_seed;
	crypto::PublicKey host_key{};
	std::unique_ptr<TlsContext> tls = make_tls(host_seed, host_key);
	server::ServerSender sender{ table, udp.get() };
	server::TunRouter router;
	server::ClientReceiver receiver;
	server::SessionControl control;
	server::WorkerContext context;
	server::SessionSet sessions{ context };
	server::Acceptor acceptor{ sessions };
	server::Sweeper sweeper{ loop, sessions };
	sockaddr_in tcp_address{};
	UniqueFd listener;
	std::vector<std::string> ups;
	std::vector<std::pair<std::string, ctrl::Code>> downs;
	std::vector<server::SessionPlace> replaced;

	explicit Worker(const server::RegistryLimits& limits = {}, bool udp_available = true,
	                bool udp_gro = false)
	    : registry(limits),
	      router(0, { SUBNET, SUBNET6 }, registry.owners(), table, pool, sender,
	             [](std::uint8_t /*worker*/, std::span<const std::uint8_t> /*packet*/)
	             { return false; }),
	      receiver(table, pool, router, false), control(sender, pool, udp_available),
	      context{ 0,       loop,    logger,  *tls,
	               registry, table,  sender,  receiver,
	               control,  { SUBNET, 1400, SUBNET6, { { 9, 9, 9, 9 } } },
	               {},       {} }
	{
		std::array<int, 2> ends{};

		EXPECT_EQ(0, ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
		                          ends.data()));
		tun.reset(ends[0]);
		internet.reset(ends[1]);
		EXPECT_EQ(Err::ok, router.start(loop, tun.get(), [](const char* /*why*/) {}));
		EXPECT_TRUE(!udp_gro || os::enable_udp_gro(udp.get()));
		EXPECT_EQ(Err::ok, receiver.start(
		                       loop, udp.get(), tun.get(),
		                       [this](server::DataSession& session, const ctrl::Message& message)
		                       { control.on_udp(session, message); },
		                       [](const char* /*why*/) {}, false, udp_gro));
		context.events.up = [this](const std::string& name, const TunConfig::Ip4& /*ip*/)
		{ ups.push_back(name); };
		context.events.down =
		    [this](const std::string& name, ctrl::Code reason, const server::SessionCounters& /*counters*/)
		{ downs.emplace_back(name, reason); };
		context.events.replaced_elsewhere = [this](const server::SessionPlace& place)
		{ replaced.push_back(place); };
		listener = tcp_listener(tcp_address);
		EXPECT_EQ(Err::ok, acceptor.start(listener.get()));
		sweeper.start();
	}

	/** @brief Stops the worker the way SessionSet asks for. */
	~Worker()
	{
		sweeper.stop();
		acceptor.stop();
		router.stop();
		receiver.stop();
		sessions.for_each([](server::ServerSession& session)
		                  { session.end(server::Ending::quiet, ctrl::Code::shutdown); });
		sessions.reap();
		while (0 != uv_run(loop.get(), UV_RUN_DEFAULT))
		{
		}
	}

	Worker(const Worker&) = delete;
	Worker& operator=(const Worker&) = delete;

	static std::unique_ptr<TlsContext> make_tls(crypto::SecretKey& seed, crypto::PublicKey& key)
	{
		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, crypto::ed25519_public(seed, key));
		return TlsContext::create(TlsRole::server, seed);
	}

	/** @brief Makes a client: an authorized one unless `name` is empty. */
	std::unique_ptr<Peer> peer(std::uint8_t seed_byte, const std::string& name = "alice",
	                           bool speak_tls = true,
	                           proto::Version newest = proto::Version::v3)
	{
		auto made = std::make_unique<Peer>(tcp_address, host_key, seed_byte, speak_tls, newest);

		if (!name.empty())
		{
			context.authorized[made->key] = name;
		}
		return made;
	}

	/** @brief Runs the loop and the clients until `done` or WAIT_MS. @return done(). */
	bool run_until(const std::function<bool()>& done, std::initializer_list<Peer*> peers)
	{
		for (int waited = 0; WAIT_MS > waited; ++waited)
		{
			(void)uv_run(loop.get(), UV_RUN_NOWAIT);
			for (Peer* const peer : peers)
			{
				peer->pump();
			}
			if (done())
			{
				return true;
			}
			(void)::poll(nullptr, 0, 1);
		}
		return false;
	}

	/** @brief Runs until a client has its TUN_CONFIG. @return Whether it came. */
	bool log_in(Peer& peer)
	{
		return run_until([&peer] { return nullptr != peer.config(); }, { &peer });
	}

	/** @return The last session that hasn't ended, or nullptr. */
	const server::ServerSession* only_session()
	{
		const server::ServerSession* found = nullptr;

		sessions.for_each([&found](server::ServerSession& session) { found = &session; });
		return found;
	}

	/** @brief Runs until a client that waits has finished TLS and the server knows its key. */
	bool reach_hello_wait(Peer& peer)
	{
		peer.hello.reset();
		return run_until(
		    [this]
		    {
			    const server::ServerSession* const session = only_session();

			    return nullptr != session &&
			           server::ServerSession::State::hello_wait == session->state();
		    },
		    { &peer });
	}

	/** @brief Lets a few rounds pass. */
	void settle(std::initializer_list<Peer*> peers)
	{
		int rounds = 0;

		(void)run_until([&rounds] { return 20 <= ++rounds; }, peers);
	}

	[[nodiscard]] std::uint64_t now()
	{
		return uv_now(loop.get());
	}
};

} // namespace

TEST(a_client_logs_in_and_gets_tun_config)
{
	Worker worker;
	auto alice = worker.peer(1, "alice", true, proto::Version::v2);

	ASSERT_TRUE(worker.log_in(*alice));
	const TunConfig& config = *alice->config();

	ASSERT_EQ(0U, alice->find(ctrl::Type::tun_config)->request_id);
	ASSERT_TRUE(nullptr == alice->welcome());
	ASSERT_TRUE(proto::Version::v2 == worker.only_session()->peer().protocol);
	ASSERT_EQ(std::string(), worker.only_session()->peer().software_version);
	ASSERT_TRUE(CLIENT_IP == config.tun_ip);
	ASSERT_EQ(TunConfig::PREFIX_LEN, config.prefix_len);
	ASSERT_EQ(CLIENT_SLOT, server::slot_of(config.session_id));
	ASSERT_EQ(0U, (config.session_id >> 8U) & 0xFFU);
	ASSERT_EQ(1400U, config.mtu);
	ASSERT_TRUE(config.tun_ip6.has_value());
	ASSERT_TRUE(server::client_ip6(SUBNET6, CLIENT_SLOT) == *config.tun_ip6);
	ASSERT_EQ(1U, config.dns.size());
	ASSERT_EQ(1U, worker.ups.size());
	ASSERT_EQ(std::string("alice"), worker.ups[0]);
	ASSERT_EQ(1U, worker.registry.session_count());
	ASSERT_EQ(0U, worker.registry.handshake_count());
	ASSERT_TRUE(nullptr != worker.table[CLIENT_SLOT]);
	ASSERT_EQ(config.session_id, worker.table[CLIENT_SLOT]->session_id);
}

TEST(a_version_3_client_gets_welcome)
{
	Worker worker;
	auto alice = worker.peer(1);

	alice->hello->udp_ciphers.insert(alice->hello->udp_ciphers.begin(), UdpCipher{ 9 });
	alice->hello->features = 0xFF; // from a newer client
	ASSERT_TRUE(worker.log_in(*alice));
	ASSERT_TRUE(nullptr != alice->welcome());
	const Welcome& welcome = *alice->welcome();

	ASSERT_EQ(1U, alice->messages.size());
	ASSERT_EQ(0U, alice->messages[0].request_id);
	ASSERT_TRUE(is_answer(welcome, *alice->hello));
	ASSERT_EQ(0U, welcome.features);
	ASSERT_EQ(software_version(), std::string_view(welcome.software_version));
	ASSERT_TRUE(CLIENT_IP == welcome.tunnel.tun_ip);
	ASSERT_EQ(CLIENT_SLOT, server::slot_of(welcome.tunnel.session_id));
	ASSERT_EQ(1400U, welcome.tunnel.mtu);
	ASSERT_TRUE(server::client_ip6(SUBNET6, CLIENT_SLOT) == *welcome.tunnel.tun_ip6);
	ASSERT_EQ(1U, welcome.tunnel.dns.size());
	ASSERT_EQ(1U, worker.ups.size());
	ASSERT_EQ(0U, worker.registry.handshake_count());
	ASSERT_TRUE(proto::Version::v3 == worker.only_session()->peer().protocol);
	ASSERT_EQ(std::string("1.2.3"), worker.only_session()->peer().software_version);
}

TEST(a_client_waiting_for_hello_holds_its_handshake_and_times_out)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.reach_hello_wait(*alice));
	ASSERT_EQ(1U, worker.registry.handshake_count());
	ASSERT_EQ(0U, worker.registry.session_count());
	ASSERT_TRUE(alice->messages.empty());
	worker.sweeper.sweep(worker.only_session()->started_ms() + proto::HANDSHAKE_TIMEOUT_MS - 1);
	ASSERT_EQ(1U, worker.sessions.size());
	worker.sweeper.sweep(worker.only_session()->started_ms() + proto::HANDSHAKE_TIMEOUT_MS);
	ASSERT_EQ(0U, worker.sessions.size());
	ASSERT_EQ(0U, worker.registry.handshake_count());
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->closed_with(ctrl::Code::timeout));
	ASSERT_TRUE(worker.ups.empty() && worker.downs.empty()); // it never was up
}

TEST(a_key_revoked_before_hello_is_refused)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.reach_hello_wait(*alice));
	worker.sessions.set_authorized({});
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->refused_with(ctrl::Code::revoked));
	ASSERT_TRUE(worker.ups.empty());
}

TEST(only_hello_may_come_first)
{
	const Bytes packet = ipv4(CLIENT_IP, { 1, 1, 1, 1 }, 1);
	const auto refused_with = [](ctrl::Code code, const std::function<void(Peer&)>& send_first)
	{
		Worker worker;
		auto alice = worker.peer(1);

		ASSERT_TRUE(worker.reach_hello_wait(*alice));
		send_first(*alice);
		ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
		ASSERT_TRUE(worker.ups.empty());
		ASSERT_EQ(0U, worker.registry.session_count());
		return alice->refused_with(code);
	};
	using enum ctrl::Code;

	ASSERT_TRUE(refused_with(protocol_error,
	                         [&](Peer& p) { p.send_frame(proto::FRAME_DATA, packet); }));
	ASSERT_TRUE(refused_with(protocol_error, [](Peer& p) { p.send({ 1, ctrl::Heartbeat{} }); }));
	ASSERT_TRUE(refused_with(protocol_error, [](Peer& p) { p.send({ 1, own_hello("1") }); }));
	// An empty WELCOME, an unknown type, HELLO without its required fields, and HELLO with an
	// unknown critical field.
	ASSERT_TRUE(refused_with(protocol_error, [](Peer& p)
	                         { p.send_frame(proto::FRAME_CONTROL, from_hex("11000000000000")); }));
	ASSERT_TRUE(refused_with(protocol_error, [](Peer& p)
	                         { p.send_frame(proto::FRAME_CONTROL, from_hex("20000000000000")); }));
	ASSERT_TRUE(refused_with(protocol_error, [](Peer& p)
	                         { p.send_frame(proto::FRAME_CONTROL, from_hex("10000000000000")); }));
	ASSERT_TRUE(refused_with(unsupported, [](Peer& p)
	                         { p.send_frame(proto::FRAME_CONTROL,
		                                    from_hex("1000000000000490010000")); }));
	ASSERT_TRUE(refused_with(unsupported,
	                         [](Peer& p)
	                         {
		                         Hello hello = own_hello("1");

		                         hello.udp_ciphers = { UdpCipher{ 9 } };
		                         p.send({ 0, hello });
	                         }));
}

TEST(a_second_hello_is_a_protocol_error)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 0, *alice->hello });
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->refused_with(ctrl::Code::protocol_error));
}

TEST(unknown_messages_end_only_version_2_sessions)
{
	const Bytes request = from_hex("20000000070000"); // type 0x20, request_id 7
	const Bytes notice = from_hex("20000000000000");
	Worker worker;
	auto alice = worker.peer(1);
	auto bob = worker.peer(2, "bob", true, proto::Version::v2);

	ASSERT_TRUE(worker.log_in(*alice));
	ASSERT_TRUE(worker.log_in(*bob));
	alice->send_frame(proto::FRAME_CONTROL, notice);
	alice->send_frame(proto::FRAME_CONTROL, request);
	alice->send({ 8, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != alice->reply(8, ctrl::Type::pong); },
	                             { alice.get(), bob.get() }));
	const ctrl::Message* const refused = alice->reply(7, ctrl::Type::error);

	ASSERT_TRUE(nullptr != refused);
	ASSERT_TRUE(ctrl::Code::unsupported == std::get<ctrl::Error>(refused->body).code);
	ASSERT_EQ(3U, alice->messages.size()); // WELCOME, ERROR, PONG: the notice got no answer
	ASSERT_EQ(2U, worker.registry.session_count());

	bob->send_frame(proto::FRAME_CONTROL, request);
	ASSERT_TRUE(worker.run_until([&] { return bob->eof; }, { alice.get(), bob.get() }));
	ASSERT_TRUE(bob->refused_with(ctrl::Code::protocol_error));
	ASSERT_EQ(1U, worker.registry.session_count());
}

TEST(an_unknown_key_gets_auth_failed)
{
	Worker worker;
	auto stranger = worker.peer(2, "");

	ASSERT_TRUE(worker.run_until([&] { return stranger->eof; }, { stranger.get() }));
	ASSERT_TRUE(stranger->refused_with(ctrl::Code::auth_failed));
	ASSERT_TRUE(nullptr == stranger->config());
	ASSERT_EQ(0U, worker.registry.session_count());
	ASSERT_EQ(0U, worker.registry.handshake_count());
	ASSERT_TRUE(worker.ups.empty());
	ASSERT_TRUE(worker.downs.empty()); // it never was up
}

TEST(control_messages_get_answers)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 7, ctrl::Heartbeat{} });
	alice->send({ 8, ctrl::UdpRegister{} });
	ASSERT_TRUE(worker.run_until(
	    [&] { return nullptr != alice->reply(8, ctrl::Type::udp_register_ack); }, { alice.get() }));
	ASSERT_TRUE(nullptr != alice->reply(7, ctrl::Type::pong));
	ASSERT_TRUE(worker.table[CLIENT_SLOT]->udp_allowed);

	worker.table[CLIENT_SLOT]->transport = server::Transport::udp;
	alice->send({ 9, ctrl::FallbackNotice{ 0 } });
	alice->send({ 10, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != alice->reply(10, ctrl::Type::pong); },
	                             { alice.get() }));
	ASSERT_TRUE(server::Transport::tcp == worker.table[CLIENT_SLOT]->transport);
	ASSERT_EQ(1U, worker.registry.session_count());
}

TEST(udp_register_is_refused_without_udp)
{
	Worker worker({}, false);
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 5, ctrl::UdpRegister{} });
	alice->send({ 6, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != alice->reply(6, ctrl::Type::pong); },
	                             { alice.get() }));
	const ctrl::Message* const refused = alice->reply(5, ctrl::Type::error);

	ASSERT_TRUE(nullptr != refused);
	ASSERT_TRUE(ctrl::Code::udp_unavailable == std::get<ctrl::Error>(refused->body).code);
	ASSERT_TRUE(!worker.table[CLIENT_SLOT]->udp_allowed);
	ASSERT_TRUE(nullptr == alice->find(ctrl::Type::close)); // the session goes on
}

TEST(test_mode_drops_the_first_heartbeats)
{
	Worker worker;
	auto alice = worker.peer(1);

	worker.control.set_drop_heartbeats(2);
	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 1, ctrl::Heartbeat{} });
	alice->send({ 2, ctrl::Heartbeat{} });
	alice->send({ 3, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != alice->reply(3, ctrl::Type::pong); },
	                             { alice.get() }));
	ASSERT_TRUE(nullptr == alice->reply(1, ctrl::Type::pong));
	ASSERT_TRUE(nullptr == alice->reply(2, ctrl::Type::pong));
}

TEST(test_mode_blackhole_mutes_a_session_for_a_while)
{
	Worker worker;
	auto alice = worker.peer(1);

	worker.context.blackhole_ms = 5000;
	ASSERT_TRUE(worker.log_in(*alice)); // TUN_CONFIG still arrives
	server::DataSession& session = *worker.table[CLIENT_SLOT];
	const std::uint64_t until = session.muted_until_ms;

	ASSERT_TRUE(0 != until);
	alice->send({ 4, ctrl::Heartbeat{} });
	worker.settle({ alice.get() });
	ASSERT_TRUE(nullptr == alice->reply(4, ctrl::Type::pong));

	worker.sweeper.sweep(until - 1);
	ASSERT_EQ(until, session.muted_until_ms);
	worker.sweeper.sweep(until);
	ASSERT_EQ(0U, session.muted_until_ms);
	alice->send({ 5, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != alice->reply(5, ctrl::Type::pong); },
	                             { alice.get() }));
}

TEST(a_rekey_installs_the_new_keys)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	crypto::SecretKey exporter;
	SessionKeys keys(Role::client);
	PacketCodec codec(keys);
	crypto::SecretKey eph;
	crypto::PublicKey eph_pub{};

	ASSERT_EQ(Err::ok, alice->tls->take_udp_secret(exporter));
	ASSERT_EQ(Err::ok, keys.install_initial(exporter));
	ASSERT_EQ(Err::ok, crypto::x25519_keypair(eph, eph_pub));
	alice->send({ 3, ctrl::Rekey{ 1, eph_pub } });
	alice->send({ 4, ctrl::Rekey{ 2, eph_pub } }); // the first isn't confirmed yet
	ASSERT_TRUE(worker.run_until([&] { return nullptr != alice->reply(4, ctrl::Type::error); },
	                             { alice.get() }));
	const ctrl::Message* const ack = alice->reply(3, ctrl::Type::rekey_ack);

	ASSERT_TRUE(nullptr != ack);
	ASSERT_TRUE(ctrl::Code::rekey_failed ==
	            std::get<ctrl::Error>(alice->reply(4, ctrl::Type::error)->body).code);
	const auto& answer = std::get<ctrl::RekeyAck>(ack->body);
	crypto::SecretKey shared;

	ASSERT_EQ(1U, answer.new_key_id);
	ASSERT_EQ(Err::ok, crypto::x25519_shared(eph, answer.eph_pub, shared));
	ASSERT_EQ(Err::ok, keys.rekey(shared, 1));

	// A packet under the new key opens on the server.
	const Bytes plain = ipv4(CLIENT_IP, INTERNET, 5);
	PacketBuffer buffer;
	PacketKind kind = PacketKind::control;

	std::ranges::copy(plain, buffer.append(plain.size()));
	ASSERT_EQ(Err::ok, codec.seal(buffer, PacketKind::tunnel));
	ASSERT_EQ(1U, buffer.data()[1]); // key_id
	ASSERT_EQ(Err::ok, worker.table[CLIENT_SLOT]->codec.open(buffer, worker.now(), kind));
	ASSERT_TRUE(PacketKind::tunnel == kind);
	ASSERT_TRUE(std::ranges::equal(plain, buffer.data()));
}

TEST(udp_probe_gets_a_pong)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 2, ctrl::UdpRegister{} });
	ASSERT_TRUE(worker.run_until(
	    [&] { return nullptr != alice->reply(2, ctrl::Type::udp_register_ack); }, { alice.get() }));
	crypto::SecretKey exporter;
	SessionKeys keys(Role::client);
	PacketCodec codec(keys);
	sockaddr_in address{};
	const UniqueFd socket = udp_socket(address);
	Bytes probe;
	PacketBuffer buffer;

	ASSERT_EQ(Err::ok, alice->tls->take_udp_secret(exporter));
	ASSERT_EQ(Err::ok, keys.install_initial(exporter));
	ASSERT_EQ(Err::ok, ctrl::encode({ 0, ctrl::UdpProbe{ 0x1122334455667788 } }, probe));
	std::ranges::copy(probe, buffer.append(probe.size()));
	ASSERT_EQ(Err::ok, codec.seal(buffer, PacketKind::control));
	ASSERT_EQ(Err::ok, push_session_id(buffer, alice->config()->session_id));
	ASSERT_EQ(static_cast<ssize_t>(buffer.data().size()),
	          ::sendto(socket.get(), buffer.data().data(), buffer.data().size(), 0,
	                   reinterpret_cast<const sockaddr*>(&worker.udp_address),
	                   sizeof(worker.udp_address)));
	Bytes pong;

	ASSERT_TRUE(worker.run_until(
	    [&]
	    {
		    pong = receive(socket.get(), 0);
		    return !pong.empty();
	    },
	    { alice.get() }));
	PacketBuffer reply;
	std::uint32_t id = 0;
	PacketKind kind = PacketKind::tunnel;
	ctrl::Message message;

	std::ranges::copy(pong, reply.append(pong.size()));
	ASSERT_EQ(Err::ok, pull_session_id(reply, id));
	ASSERT_EQ(alice->config()->session_id, id);
	ASSERT_EQ(Err::ok, codec.open(reply, worker.now(), kind));
	ASSERT_TRUE(PacketKind::control == kind);
	ASSERT_EQ(Err::ok, ctrl::decode(reply.data(), message));
	ASSERT_EQ(0x1122334455667788U, std::get<ctrl::UdpProbePong>(message.body).nonce);
}

TEST(a_gso_burst_of_datagrams_reaches_vpns0_through_gro_in_order)
{
	Worker worker({}, true, true);
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 2, ctrl::UdpRegister{} });
	ASSERT_TRUE(worker.run_until(
	    [&] { return nullptr != alice->reply(2, ctrl::Type::udp_register_ack); }, { alice.get() }));
	crypto::SecretKey exporter;
	SessionKeys keys(Role::client);
	PacketCodec codec(keys);
	sockaddr_in address{};
	const UniqueFd socket = udp_socket(address);
	std::vector<Bytes> sent;
	std::vector<std::unique_ptr<PacketBuffer>> sealed;
	std::vector<os::OutDatagram> out;

	ASSERT_EQ(Err::ok, alice->tls->take_udp_secret(exporter));
	ASSERT_EQ(Err::ok, keys.install_initial(exporter));
	for (std::uint8_t mark = 0; 100 > mark; ++mark)
	{
		// More than IO_BATCH datagrams of one size: the kernel joins them into few reads.
		sent.push_back(ipv4(CLIENT_IP, INTERNET, mark));
		sealed.push_back(std::make_unique<PacketBuffer>());
		std::ranges::copy(sent.back(), sealed.back()->append(sent.back().size()));
		ASSERT_EQ(Err::ok, codec.seal(*sealed.back(), PacketKind::tunnel));
		ASSERT_EQ(Err::ok, push_session_id(*sealed.back(), alice->config()->session_id));
		out.push_back({ sealed.back()->data(), &worker.udp_address });
	}
	os::UdpSender sender(true);

	ASSERT_EQ(0U, sender.send(socket.get(), out));
	ASSERT_TRUE(sender.gso());
	std::vector<Bytes> arrived;

	ASSERT_TRUE(worker.run_until(
	    [&]
	    {
		    for (Bytes packet = receive(worker.internet.get(), 0); !packet.empty();
		         packet = receive(worker.internet.get(), 0))
		    {
			    arrived.push_back(std::move(packet));
		    }
		    return sent.size() == arrived.size();
	    },
	    { alice.get() }));
	ASSERT_TRUE(sent == arrived);
	ASSERT_EQ(0U, worker.receiver.dropped());
}

TEST(data_frames_reach_vpns0_and_come_back)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	const Bytes out = ipv4(CLIENT_IP, INTERNET, 7);
	Bytes arrived;

	alice->send_frame(proto::FRAME_DATA, out);
	ASSERT_TRUE(worker.run_until(
	    [&]
	    {
		    arrived = receive(worker.internet.get(), 0);
		    return !arrived.empty();
	    },
	    { alice.get() }));
	ASSERT_TRUE(out == arrived);

	const Bytes back = ipv4(INTERNET, CLIENT_IP, 9);

	ASSERT_EQ(static_cast<ssize_t>(back.size()),
	          ::send(worker.internet.get(), back.data(), back.size(), 0));
	ASSERT_TRUE(worker.run_until([&] { return !alice->packets.empty(); }, { alice.get() }));
	ASSERT_TRUE(back == alice->packets[0]);
}

TEST(a_server_only_message_is_a_protocol_error)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 1, ctrl::Pong{} });
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->refused_with(ctrl::Code::protocol_error));
	ASSERT_EQ(0U, worker.registry.session_count());
	ASSERT_TRUE(nullptr == worker.table[CLIENT_SLOT]);
	ASSERT_EQ(1U, worker.downs.size());
	ASSERT_TRUE(ctrl::Code::protocol_error == worker.downs[0].second);
}

TEST(a_bad_frame_is_a_protocol_error)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send_frame(7, { 1, 2, 3 });
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->refused_with(ctrl::Code::protocol_error));
	ASSERT_EQ(0U, worker.registry.session_count());
}

TEST(a_client_close_ends_the_session_quietly)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice->send({ 0, ctrl::Close{ ctrl::Code::normal } });
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(nullptr == alice->find(ctrl::Type::close));
	ASSERT_EQ(0U, worker.registry.session_count());
	ASSERT_EQ(1U, worker.downs.size());
	ASSERT_TRUE(ctrl::Code::normal == worker.downs[0].second);
	ASSERT_EQ(0U, worker.sessions.size());
}

TEST(a_dropped_connection_ends_the_session)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	alice.reset();
	ASSERT_TRUE(worker.run_until([&] { return 0U == worker.registry.session_count(); }, {}));
	ASSERT_EQ(1U, worker.downs.size());
}

TEST(the_same_key_takes_over_its_slot)
{
	Worker worker;
	auto first = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*first));
	auto second = worker.peer(1);

	ASSERT_TRUE(worker.run_until([&] { return nullptr != second->config() && first->eof; },
	                             { first.get(), second.get() }));
	ASSERT_TRUE(first->closed_with(ctrl::Code::normal));
	ASSERT_TRUE(CLIENT_IP == second->config()->tun_ip);
	ASSERT_TRUE(first->config()->session_id != second->config()->session_id);
	ASSERT_EQ(second->config()->session_id, worker.table[CLIENT_SLOT]->session_id);
	ASSERT_EQ(1U, worker.registry.session_count()); // the old one's release was ignored
	ASSERT_EQ(1U, worker.sessions.size());
	ASSERT_TRUE(worker.replaced.empty());

	second->send({ 4, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != second->reply(4, ctrl::Type::pong); },
	                             { second.get() }));
}

TEST(a_session_on_another_worker_is_handed_to_it)
{
	Worker worker;
	auto alice = worker.peer(1);
	server::Claim elsewhere;

	ASSERT_EQ(Err::ok, worker.registry.claim(alice->key, 1, worker.now(), elsewhere));
	ASSERT_TRUE(worker.log_in(*alice));
	ASSERT_EQ(1U, worker.replaced.size());
	ASSERT_TRUE(elsewhere.place == worker.replaced[0]);
	ASSERT_EQ(elsewhere.place.slot, server::slot_of(alice->config()->session_id));
}

TEST(a_slow_handshake_times_out)
{
	Worker worker;
	auto silent = worker.peer(3, "", false);

	ASSERT_TRUE(worker.run_until([&] { return 1U == worker.registry.handshake_count(); },
	                             { silent.get() }));
	std::uint64_t started = 0;

	worker.sessions.for_each([&started](server::ServerSession& session)
	                         { started = session.started_ms(); });
	worker.sweeper.sweep(started + proto::HANDSHAKE_TIMEOUT_MS - 1);
	worker.settle({ silent.get() });
	ASSERT_TRUE(!silent->eof);

	worker.sweeper.sweep(started + proto::HANDSHAKE_TIMEOUT_MS);
	ASSERT_TRUE(worker.run_until([&] { return silent->eof; }, { silent.get() }));
	ASSERT_EQ(0U, worker.registry.handshake_count());
	ASSERT_TRUE(worker.downs.empty());
}

TEST(an_idle_session_gets_close_timeout)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	const std::uint64_t last = worker.table[CLIENT_SLOT]->last_valid_ms;

	worker.sweeper.sweep(last + proto::SERVER_IDLE_MS - 1);
	worker.settle({ alice.get() });
	ASSERT_TRUE(!alice->eof);

	worker.sweeper.sweep(last + proto::SERVER_IDLE_MS);
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->closed_with(ctrl::Code::timeout));
	ASSERT_EQ(0U, worker.registry.session_count());
}

TEST(a_revoked_key_is_closed_and_others_stay)
{
	Worker worker;
	auto alice = worker.peer(1, "alice");
	auto bob = worker.peer(2, "bob");

	ASSERT_TRUE(worker.log_in(*alice));
	ASSERT_TRUE(worker.log_in(*bob));
	worker.sessions.set_authorized({ { bob->key, "bob" } });
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get(), bob.get() }));
	ASSERT_TRUE(alice->refused_with(ctrl::Code::revoked));

	bob->send({ 1, ctrl::Heartbeat{} });
	ASSERT_TRUE(worker.run_until([&] { return nullptr != bob->reply(1, ctrl::Type::pong); },
	                             { bob.get() }));
	ASSERT_EQ(1U, worker.registry.session_count());
}

TEST(a_kick_ends_one_session)
{
	Worker worker;
	auto alice = worker.peer(1);

	ASSERT_TRUE(worker.log_in(*alice));
	const std::optional<server::SessionPlace> place = worker.registry.find(alice->key);

	ASSERT_TRUE(place.has_value());
	ASSERT_TRUE(worker.sessions.end_at(*place, server::Ending::error, ctrl::Code::revoked));
	ASSERT_TRUE(!worker.sessions.end_at(*place, server::Ending::error, ctrl::Code::revoked));
	worker.sender.flush();
	ASSERT_TRUE(worker.run_until([&] { return alice->eof; }, { alice.get() }));
	ASSERT_TRUE(alice->refused_with(ctrl::Code::revoked));
}

TEST(stop_sends_close_shutdown)
{
	Worker worker;
	auto alice = worker.peer(1, "alice");
	auto bob = worker.peer(2, "bob");

	ASSERT_TRUE(worker.log_in(*alice));
	ASSERT_TRUE(worker.log_in(*bob));
	worker.sessions.end_all(ctrl::Code::shutdown);
	ASSERT_TRUE(worker.run_until([&] { return alice->eof && bob->eof; },
	                             { alice.get(), bob.get() }));
	ASSERT_TRUE(alice->closed_with(ctrl::Code::shutdown));
	ASSERT_TRUE(bob->closed_with(ctrl::Code::shutdown));
	ASSERT_EQ(0U, worker.registry.session_count());
	ASSERT_EQ(2U, worker.downs.size());
}

TEST(a_full_server_closes_before_tls)
{
	server::RegistryLimits limits;

	limits.max_clients = 1;
	Worker worker(limits);
	auto alice = worker.peer(1, "alice");

	ASSERT_TRUE(worker.log_in(*alice));
	auto bob = worker.peer(2, "bob");

	ASSERT_TRUE(worker.run_until([&] { return bob->eof; }, { bob.get() }));
	ASSERT_TRUE(TlsState::open != bob->tls->state());
	ASSERT_TRUE(bob->messages.empty());
	ASSERT_EQ(1U, worker.acceptor.refused());
	ASSERT_EQ(1U, worker.registry.session_count());
}

TEST(too_many_handshakes_are_refused)
{
	server::RegistryLimits limits;

	limits.handshakes_in_progress = 1;
	Worker worker(limits);
	auto first = worker.peer(3, "", false);

	ASSERT_TRUE(worker.run_until([&] { return 1U == worker.registry.handshake_count(); },
	                             { first.get() }));
	auto second = worker.peer(4, "", false);

	ASSERT_TRUE(worker.run_until([&] { return second->eof; }, { first.get(), second.get() }));
	ASSERT_TRUE(!first->eof);
	ASSERT_EQ(1U, worker.acceptor.refused());
}
