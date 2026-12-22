// The client's main thread (SRD/docs/03-client-architecture.md §4) with a fake system and no VPN
// server: startup, the reconnect loop, the question about a server's key, the control socket and
// both ways to exit. The session itself is tested over loopback in test_net_engine.cpp.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/supervisor.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/line_proto.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <future>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using namespace vpn;
using namespace vpn::client;

namespace
{

constexpr int WAIT_MS = 10000;

/** A client's files, its fake system, and the client while it runs. */
class Client
{
public:
	Client()
	{
		crypto::SecretKey seed;

		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, keyfile::save_seed(dir_.file("client_key"), seed, false));
		// A bound socket that doesn't listen until a test wants it: every connect is refused at once.
		sockaddr_in address{};
		socklen_t size = sizeof(address);

		address.sin_family = AF_INET;
		address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		EXPECT_EQ(0, ::bind(server_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
		EXPECT_EQ(0, ::getsockname(server_.get(), reinterpret_cast<sockaddr*>(&address), &size));
		std::ofstream(config) << "[server]\nip = 127.0.0.1\ntcp_port = " << ntohs(address.sin_port)
		                      << "\nudp_port = 52550\n"
		                      << "[tunnel]\nudp_enabled = true\nkill_switch = false\n"
		                      << "[logging]\nlevel = warn\n"
		                      << "[paths]\nclient_key = " << dir_.file("client_key") << "\n"
		                      << "known_hosts = " << dir_.file("known_hosts") << "\n"
		                      << "control_socket = " << socket << "\n"
		                      << "state_file = " << dir_.file("state") << "\n";
		platform_.check_privileges = false;
		platform_.resolv_conf = dir_.file("resolv.conf");
		platform_.system = [](const Settings& /*settings*/, const std::string& /*resolv_conf*/)
		{
			ClientSystem system;

			system.tun = std::make_unique<Tun>();
			system.routes = std::make_unique<Routes>();
			system.dns = std::make_unique<Dns>();
			system.kill_switch = std::make_unique<KillSwitch>();
			return system;
		};
	}

	~Client()
	{
		if (exit_.valid())
		{
			(void)ask("disconnect");
			(void)exit_.wait_for(std::chrono::milliseconds(WAIT_MS));
		}
	}

	Client(const Client&) = delete;
	Client& operator=(const Client&) = delete;

	/** @brief Runs the client on a thread and waits for its control socket. */
	bool start()
	{
		exit_ = std::async(std::launch::async,
		                   [this]
		                   {
			                   FileLogger logger;
			                   Supervisor supervisor({ config, false }, platform_, logger);

			                   return supervisor.run();
		                   });
		return wait_until([this] { return 1 == ask("status").size(); });
	}

	/** @return The exit code, or -1 when the client didn't stop in time. */
	int exit_code()
	{
		if (std::future_status::ready != exit_.wait_for(std::chrono::milliseconds(WAIT_MS)))
		{
			return -1;
		}
		return exit_.get();
	}

	/** @brief Sends one command on a new connection. @return The reply lines. */
	[[nodiscard]] std::vector<std::string> ask(std::string_view command) const
	{
		Connection connection;
		std::vector<std::string> lines;

		if (!connection.open(socket))
		{
			return lines;
		}
		connection.send(std::string(command) + "\n");
		(void)::shutdown(connection.fd(), SHUT_WR);
		for (std::string line = connection.read(); !line.empty(); line = connection.read())
		{
			lines.push_back(line);
		}
		return lines;
	}

	/** @brief Accepts one connection on the server's address. @return It, or an empty one after WAIT_MS. */
	[[nodiscard]] UniqueFd accept() const
	{
		pollfd ready{ server_.get(), POLLIN, 0 };

		(void)::listen(server_.get(), 1);
		if (1 != ::poll(&ready, 1, WAIT_MS))
		{
			return UniqueFd();
		}
		return UniqueFd(::accept4(server_.get(), nullptr, nullptr, SOCK_CLOEXEC));
	}

	/** @brief Polls a condition for at most WAIT_MS. */
	static bool wait_until(const std::function<bool()>& done)
	{
		for (int waited = 0; WAIT_MS > waited; waited += 10)
		{
			if (done())
			{
				return true;
			}
			(void)::poll(nullptr, 0, 10);
		}
		return false;
	}

	/** A control connection that stays open. */
	class Connection
	{
	public:
		bool open(const std::string& path)
		{
			sockaddr_un address{};
			const timeval timeout{ 10, 0 };

			address.sun_family = AF_UNIX;
			std::ranges::copy(path, address.sun_path);
			(void)::setsockopt(fd_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
			return 0 == ::connect(fd_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address));
		}

		void send(std::string_view text) const
		{
			(void)::send(fd_.get(), text.data(), text.size(), MSG_NOSIGNAL);
		}

		[[nodiscard]] int fd() const noexcept
		{
			return fd_.get();
		}

		/** @return The next line, or "" at the end or after 10 s. */
		std::string read()
		{
			std::string_view line;

			while (Err::again == reader_.next(line))
			{
				const std::span<char> space = reader_.space();
				const ssize_t size = ::recv(fd_.get(), space.data(), space.size(), 0);

				if (0 > size && EINTR == errno)
				{
					continue;
				}
				if (0 >= size)
				{
					return {};
				}
				reader_.commit(static_cast<std::size_t>(size));
			}
			return std::string(line);
		}

	private:
		UniqueFd fd_{ ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
		line::Reader reader_;
	};

private:
	// Nothing reaches NetworkSetup::setup() here, since there is no server.
	struct Tun final : public ITunDevice
	{
		Err open(const std::string& /*name*/, bool /*vnet_header*/, std::string& /*error*/) override
		{
			return Err::ok;
		}
		Err enable_offload(std::string& /*error*/) override { return Err::ok; }
		[[nodiscard]] int fd() const noexcept override { return -1; }
		Err set_up(const std::string& /*name*/, std::uint32_t /*mtu*/, std::string& /*error*/) override
		{
			return Err::ok;
		}
		Err add_address(const std::string& /*name*/, const std::string& /*address*/,
		                std::string& /*error*/) override
		{
			return Err::ok;
		}
		Err delete_address(const std::string& /*name*/, const std::string& /*address*/,
		                   std::string& /*error*/) override
		{
			return Err::ok;
		}
		Err destroy(const std::string& /*name*/, std::string& /*error*/) override { return Err::ok; }
	};

	struct Routes final : public IRouteManager
	{
		Err default_route(os::netlink::Route& /*route*/, std::string& error) override
		{
			error = "no routes here";
			return Err::io;
		}
		Err add_route(const os::netlink::Route& /*route*/, std::string& /*error*/) override { return Err::ok; }
		Err delete_route(const os::netlink::Route& /*route*/, std::string& /*error*/) override
		{
			return Err::ok;
		}
		Err index_of(const std::string& /*interface*/, unsigned& index, std::string& /*error*/) override
		{
			index = 1;
			return Err::ok;
		}
		Err name_of(unsigned /*index*/, std::string& interface, std::string& /*error*/) override
		{
			interface = "lo";
			return Err::ok;
		}
		[[nodiscard]] bool host_has_ipv6() override { return false; }
	};

	struct Dns final : public IDnsManager
	{
		Err apply(std::span<const TunConfig::Ip4> /*servers*/, os::StateFile& /*state*/,
		          std::string& /*error*/) override
		{
			return Err::ok;
		}
		Err restore(const os::StateFile& /*state*/, std::string& /*error*/) override { return Err::ok; }
	};

	struct KillSwitch final : public IKillSwitch
	{
		Err enable(const KillSwitchRules& /*rules*/, std::string& /*error*/) override { return Err::ok; }
		Err disable(std::string& /*error*/) override { return Err::ok; }
	};

	const test::TempDir dir_;
	UniqueFd server_{ ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) };
	ClientPlatform platform_;
	std::future<int> exit_;

public:
	const std::string config = dir_.file("client.conf");
	const std::string socket = dir_.file("run/control.sock");

	/** @return A path in the client's folder. */
	[[nodiscard]] std::string file(std::string_view name) const
	{
		return dir_.file(name);
	}

	/** @brief Adds a line to a section of the config, which may be there only once. */
	void configure(std::string_view section, const std::string& line) const
	{
		std::string text = config_text();
		const std::size_t at = text.find(section);

		ASSERT_TRUE(std::string::npos != at);
		text.insert(at + section.size(), "\n" + line);
		std::ofstream(config) << text;
	}

	/** @return The config file's text. */
	[[nodiscard]] std::string config_text() const
	{
		std::stringstream text;

		text << std::ifstream(config).rdbuf();
		return text.str();
	}
};

/** @brief Answers TLS on a connection until the client closes it, or for WAIT_MS. */
void answer_tls(const UniqueFd& connection, const TlsContext& context)
{
	const std::unique_ptr<TlsSession> tls = TlsSession::create(context);
	const timeval timeout{ WAIT_MS / 1000, 0 };
	std::array<std::uint8_t, 16384> bytes{};

	(void)::setsockopt(connection.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	for (;;)
	{
		const ssize_t size = ::recv(connection.get(), bytes.data(), bytes.size(), 0);
		std::vector<std::uint8_t> output;

		if (nullptr == tls || 0 >= size)
		{
			return;
		}
		(void)tls->feed({ bytes.data(), static_cast<std::size_t>(size) });
		(void)tls->handshake();
		tls->take_output(output);
		(void)::send(connection.get(), output.data(), output.size(), MSG_NOSIGNAL);
	}
}

} // namespace

TEST(a_missing_config_exits_1)
{
	Client client;
	FileLogger logger;
	ClientPlatform platform;

	platform.check_privileges = false;
	Supervisor supervisor({ client.config + ".missing", false }, platform, logger);

	ASSERT_EQ(EXIT_FAILED, supervisor.run());
}

TEST(required_post_quantum_needs_ml_kem)
{
	if (ml_kem_available())
	{
		SKIP("this OpenSSL has ML-KEM");
	}
	Client client;
	FileLogger logger;
	ClientPlatform platform;

	client.configure("[tunnel]", "post_quantum = required");
	platform.check_privileges = false;
	Supervisor supervisor({ client.config, false }, platform, logger);

	ASSERT_EQ(EXIT_FAILED, supervisor.run());
}

TEST(another_key_saved_during_the_question_is_not_replaced)
{
	const TunConfig::Ip4 address{ 127, 0, 0, 1 };
	Client client;
	KnownHostsStore store(client.file("known_hosts"));
	crypto::SecretKey seed;
	crypto::PublicKey offered{};
	const std::string log = client.file("client.log");

	// The question goes to the control socket when stdin is no terminal.
	const UniqueFd null(::open("/dev/null", O_RDONLY | O_CLOEXEC));
	ASSERT_EQ(STDIN_FILENO, ::dup2(null.get(), STDIN_FILENO));
	client.configure("[logging]", "file = " + log);
	ASSERT_EQ(Err::ok, crypto::random_bytes(seed.span()));
	ASSERT_EQ(Err::ok, crypto::ed25519_public(seed, offered));
	crypto::PublicKey other = offered;
	other[0] ^= 1U;
	const std::unique_ptr<TlsContext> context = TlsContext::create(TlsRole::server, seed);
	ASSERT_TRUE(nullptr != context);

	ASSERT_TRUE(client.start());
	const UniqueFd connection = client.accept();
	ASSERT_TRUE(static_cast<bool>(connection));
	// The client has already looked: it knows no key for this server.
	ASSERT_EQ(Err::ok, store.accept(address, other));
	answer_tls(connection, *context);
	ASSERT_TRUE(Client::wait_until(
	    [&client] { return std::vector<std::string>{ "OK" } == client.ask("fingerprint accept"); }));
	ASSERT_EQ(EXIT_FAILED, client.exit_code());

	std::stringstream text;
	text << std::ifstream(log).rdbuf();
	EXPECT_TRUE(std::string::npos != text.str().find(host_key_changed_text(address, other, offered)));
	std::optional<crypto::PublicKey> saved;
	EXPECT_EQ(Err::ok, store.lookup(address, saved));
	EXPECT_TRUE(saved && other == *saved);
}

TEST(without_a_server_it_reconnects)
{
	Client client;

	ASSERT_TRUE(client.start());
	Client::Connection watch;

	ASSERT_TRUE(watch.open(client.socket));
	watch.send("subscribe\n");
	ASSERT_EQ(std::string("OK"), watch.read());

	std::string event;

	do
	{
		event = watch.read();
	} while (!event.empty() && !event.starts_with("EVENT reconnect "));
	ASSERT_TRUE(!event.empty()); // EVENT reconnect <delay_ms> <reason>

	std::vector<std::string> status;

	ASSERT_TRUE(Client::wait_until(
	    [&]
	    {
		    status = client.ask("status");
		    return 1 == status.size() && std::string::npos == status[0].find("reconnects=0");
	    }));
	ASSERT_TRUE(status[0].starts_with("OK state="));
	ASSERT_TRUE(std::string::npos != status[0].find(" transport=none tun_ip=none tun_ip6=none "
	                                                "server=127.0.0.1 rx_packets=0 tx_packets=0 "
	                                                "dropped=0 "));
	ASSERT_TRUE(status[0].ends_with(" rx_bytes=0 tx_bytes=0 since=none protocol=none "
	                                "server_version=none key_exchange=none")); // not RUNNING
}

TEST(settings_work_without_a_session)
{
	Client client;

	ASSERT_TRUE(client.start());
	EXPECT_EQ(std::vector<std::string>{ "OK tunnel.kill_switch=false" }, client.ask("get tunnel.kill_switch"));
	EXPECT_EQ(std::vector<std::string>{ "ERR unknown_key" }, client.ask("get tunnel.nope"));
	EXPECT_EQ(std::vector<std::string>{ "ERR not_connected" }, client.ask("set tunnel.udp_enabled false"));
	EXPECT_EQ(std::vector<std::string>{ "OK" }, client.ask("set tunnel.kill_switch true"));
	EXPECT_EQ(std::vector<std::string>{ "OK tunnel.kill_switch=true" }, client.ask("get tunnel.kill_switch"));
	EXPECT_TRUE(std::string::npos != client.config_text().find("kill_switch = true"));
	EXPECT_EQ(std::vector<std::string>{ "OK" }, client.ask("set tunnel.rekey_interval_s 600"));

	const std::vector<std::string> refused = client.ask("set server.tcp_port 1");

	ASSERT_EQ(1U, refused.size());
	EXPECT_TRUE(refused[0].starts_with("ERR invalid "));

	// Root opens the log file: nobody on the socket may choose it (threat model R11).
	const std::string log = client.file("chosen.log");
	const std::vector<std::string> log_refused = client.ask("set logging.file " + log);

	ASSERT_EQ(1U, log_refused.size());
	EXPECT_EQ(std::string("ERR invalid logging.file can't change while the client runs"),
	          log_refused[0]);
	EXPECT_TRUE(!std::filesystem::exists(log));
	EXPECT_TRUE(std::string::npos == client.config_text().find(log));
	EXPECT_EQ(std::vector<std::string>{ "ERR no_pending_fingerprint" }, client.ask("fingerprint accept"));
}

TEST(disconnect_exits_0)
{
	Client client;

	ASSERT_TRUE(client.start());
	EXPECT_EQ(std::vector<std::string>{ "OK" }, client.ask("disconnect"));
	ASSERT_EQ(EXIT_OK, client.exit_code());
}

TEST(sigterm_exits_0)
{
	Client client;

	ASSERT_TRUE(client.start());
	ASSERT_EQ(0, ::kill(::getpid(), SIGTERM));
	ASSERT_EQ(EXIT_OK, client.exit_code());
}
