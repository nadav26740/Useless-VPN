// The control socket (SRD/docs/04-config-and-control.md §4): every command against fake actions.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/control_server.hpp"
#include "vpn/line_proto.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <grp.h>
#include <mutex>
#include <optional>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace vpn;
using client::ControlServer;
using client::SetReply;

namespace
{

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

/** Answers like a running client. Runs on the loop's thread. */
struct FakeActions final : public client::ControlActions
{
	std::atomic<bool> disconnected{ false };
	std::atomic<bool> fingerprint_pending{ false };
	std::atomic<int> accepted{ -1 };
	std::mutex mutex;
	SetDone later; // a tunnel.udp_enabled change waiting for the network thread

	void query_status(StatusDone done) override
	{
		client::ClientStatus status;

		status.state = client::ClientState::running;
		status.transport = client::DataTransport::udp;
		status.tun = TunConfig{};
		status.tun->tun_ip = { 10, 8, 0, 2 };
		status.tun->tun_ip6 = TunIp6{ { 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 }, 64 };
		status.server = { 203, 0, 113, 10 };
		status.counters = { 11, 22, 3, 1500, 2600 };
		status.reconnects = 4;
		status.since = std::chrono::sys_days{ std::chrono::year{ 2026 } / 12 / 18 } +
		               std::chrono::hours{ 9 } + std::chrono::minutes{ 30 } +
		               std::chrono::milliseconds{ 5750 };
		status.peer = PeerInfo{ proto::Version::v3, "0.9.6", KeyExchange::x25519mlkem768 };
		done(status);
	}

	Err get(std::string_view key, std::string& value) override
	{
		if ("tunnel.kill_switch" != key)
		{
			return Err::invalid;
		}
		value = "false";
		return Err::ok;
	}

	void set(std::string_view key, std::string_view value, SetDone done) override
	{
		if ("tunnel.udp_enabled" == key && "true" == value)
		{
			const std::lock_guard lock(mutex);

			later = std::move(done); // replies when the test says so
			return;
		}
		if ("tunnel.udp_enabled" == key && "false" == value)
		{
			done({ SetReply::Kind::not_connected, {} });
			return;
		}
		if ("tunnel.rekey_interval_s" == key && "busy" == value)
		{
			done({ SetReply::Kind::busy, {} });
			return;
		}
		if ("tunnel.rekey_interval_s" == key && "0" == value)
		{
			done({ SetReply::Kind::invalid, "out of range" });
			return;
		}
		if ("tunnel.rekey_interval_s" == key && "1" == value)
		{
			done({ SetReply::Kind::rejected, "server said no" });
			return;
		}
		done({ SetReply::Kind::ok, {} });
	}

	Err fingerprint(bool accept) override
	{
		if (!fingerprint_pending)
		{
			return Err::again;
		}
		fingerprint_pending = false;
		accepted = accept ? 1 : 0;
		return Err::ok;
	}

	[[nodiscard]] std::optional<std::string> pending_event() const override
	{
		if (!fingerprint_pending)
		{
			return std::nullopt;
		}
		return "fingerprint 203.0.113.10 SHA256:abc";
	}

	void disconnect() override
	{
		disconnected = true;
	}
};

/** A connection that stays open. */
class Connection
{
public:
	explicit Connection(const std::string& path)
	{
		sockaddr_un address{};
		const timeval timeout{ 10, 0 };

		address.sun_family = AF_UNIX;
		std::ranges::copy(path, address.sun_path);
		EXPECT_EQ(0, ::connect(fd_.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
		(void)::setsockopt(fd_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	}

	void send(std::string_view text) const
	{
		EXPECT_EQ(static_cast<ssize_t>(text.size()), ::send(fd_.get(), text.data(), text.size(), MSG_NOSIGNAL));
	}

	void finish_sending() const
	{
		(void)::shutdown(fd_.get(), SHUT_WR);
	}

	/** @return The next line, "(closed)" at the end, or "(timeout)". */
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
				return (0 == size || ECONNRESET == errno) ? "(closed)" : "(timeout)";
			}
			reader_.commit(static_cast<std::size_t>(size));
		}
		return std::string(line);
	}

private:
	UniqueFd fd_{ ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
	line::Reader reader_;
};

/** A control server whose loop runs in a thread. */
class Fixture
{
public:
	Fixture()
	{
		server_.emplace(loop_, actions, logger_);
		std::string error;

		ASSERT_EQ(Err::ok, server_->open(path, {}, error));
		wake_ = loop::make_handle<uv_async_t>(
		    [this](uv_async_t* handle)
		    {
			    return uv_async_init(loop_.get(), handle, [](uv_async_t* async) noexcept
			                         { static_cast<Fixture*>(async->data)->on_wake(); });
		    });
		wake_->data = this;
		thread_ = std::thread([this] { loop_.run(); });
	}

	~Fixture()
	{
		if (thread_.joinable())
		{
			stopping_ = true;
			uv_async_send(wake_.get());
			thread_.join();
		}
	}

	Fixture(const Fixture&) = delete;
	Fixture& operator=(const Fixture&) = delete;

	/** @brief Sends one command on a new connection. @return Every reply line until it closes. */
	std::vector<std::string> ask(std::string_view command) const
	{
		Connection connection(path);
		std::vector<std::string> lines;

		connection.send(std::string(command) + "\n");
		connection.finish_sending();
		for (std::string line = connection.read(); "(closed)" != line && "(timeout)" != line;
		     line = connection.read())
		{
			lines.push_back(line);
		}
		return lines;
	}

	/** @brief Answers the waiting `set tunnel.udp_enabled true` on the loop's thread. */
	void answer_later()
	{
		uv_async_send(wake_.get());
	}

	FakeActions actions;

private:
	void on_wake() noexcept
	{
		if (stopping_)
		{
			server_.reset();
			wake_.reset();
			return;
		}
		const std::lock_guard lock(actions.mutex);

		if (actions.later)
		{
			actions.later({ SetReply::Kind::rejected, "UDP_UNAVAILABLE" });
			actions.later = nullptr;
		}
	}

	const test::TempDir dir_;
	QuietLogger logger_;
	loop::EventLoop loop_;
	std::optional<ControlServer> server_;
	loop::HandlePtr<uv_async_t> wake_;
	std::atomic<bool> stopping_{ false };
	std::thread thread_;

public:
	const std::string path = dir_.file("run/control.sock");
};

using Lines = std::vector<std::string>;

} // namespace

TEST(the_socket_is_root_only_without_a_group)
{
	const Fixture f;
	struct stat file = {};

	ASSERT_EQ(0, ::stat(f.path.c_str(), &file));
	ASSERT_EQ(ControlServer::SOCKET_MODE, file.st_mode & 0777);
}

TEST(a_group_gets_the_socket_and_read_write)
{
	// Our own primary group: a non-root test may give a file it owns to that group.
	const group* const own = ::getgrgid(::getgid());

	ASSERT_TRUE(nullptr != own);
	const std::string name = own->gr_name;
	const test::TempDir dir;
	const std::string path = dir.file("run/control.sock");
	QuietLogger logger;
	loop::EventLoop loop;
	FakeActions actions;
	ControlServer server(loop, actions, logger);
	std::string error;
	struct stat file = {};

	ASSERT_EQ(Err::ok, server.open(path, name, error));
	ASSERT_EQ(0, ::stat(path.c_str(), &file));
	ASSERT_EQ(ControlServer::GROUP_SOCKET_MODE, file.st_mode & 0777);
	ASSERT_EQ(::getgid(), file.st_gid);
}

TEST(an_unknown_group_is_refused)
{
	const test::TempDir dir;
	QuietLogger logger;
	loop::EventLoop loop;
	FakeActions actions;
	ControlServer server(loop, actions, logger);
	std::string error;

	ASSERT_EQ(Err::invalid, server.open(dir.file("control.sock"), "no-such-group-here", error));
	ASSERT_TRUE(std::string::npos != error.find("no-such-group-here"));
}

TEST(status_has_every_field)
{
	const Fixture f;

	ASSERT_EQ(Lines{ "OK state=RUNNING transport=udp tun_ip=10.8.0.2/24 tun_ip6=fd00:8::2/64 "
	                 "server=203.0.113.10 rx_packets=11 tx_packets=22 dropped=3 reconnects=4 "
	                 "rx_bytes=1500 tx_bytes=2600 since=2026-12-18T09:30:05Z "
	                 "protocol=3 server_version=0.9.6 key_exchange=x25519mlkem768" },
	          f.ask("status"));
}

TEST(status_without_a_tunnel_says_none)
{
	client::ClientStatus status;

	status.state = client::ClientState::reconnecting;
	ASSERT_EQ(std::string("state=RECONNECTING transport=none tun_ip=none tun_ip6=none "
	                      "server=0.0.0.0 rx_packets=0 tx_packets=0 dropped=0 reconnects=0 "
	                      "rx_bytes=0 tx_bytes=0 since=none protocol=none server_version=none "
	                      "key_exchange=none"),
	          ControlServer::status_text(status));
}

TEST(get_shows_a_setting_or_unknown_key)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "OK tunnel.kill_switch=false" }, f.ask("get tunnel.kill_switch"));
	EXPECT_EQ(Lines{ "ERR unknown_key" }, f.ask("get nope.nope"));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("get"));
}

TEST(set_replies)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "OK" }, f.ask("set tunnel.rekey_interval_s 600"));
	EXPECT_EQ(Lines{ "ERR invalid out of range" }, f.ask("set tunnel.rekey_interval_s 0"));
	EXPECT_EQ(Lines{ "ERR rejected server said no" }, f.ask("set tunnel.rekey_interval_s 1"));
	EXPECT_EQ(Lines{ "ERR busy" }, f.ask("set tunnel.rekey_interval_s busy"));
	EXPECT_EQ(Lines{ "ERR not_connected" }, f.ask("set tunnel.udp_enabled false"));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("set tunnel.udp_enabled"));
}

TEST(a_udp_switch_replies_when_it_ends)
{
	Fixture f;
	Connection connection(f.path);

	connection.send("set tunnel.udp_enabled true\nget tunnel.kill_switch\n");
	for (int i = 0; 1000 > i; ++i) // wait until the server holds the reply
	{
		const std::lock_guard lock(f.actions.mutex);

		if (f.actions.later)
		{
			break;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	f.answer_later();
	EXPECT_EQ("ERR rejected UDP_UNAVAILABLE", connection.read());
	EXPECT_EQ("OK tunnel.kill_switch=false", connection.read()); // in order, after the wait
}

TEST(fingerprint_answers_the_pending_question)
{
	Fixture f;

	EXPECT_EQ(Lines{ "ERR no_pending_fingerprint" }, f.ask("fingerprint accept"));
	f.actions.fingerprint_pending = true;
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("fingerprint maybe"));
	EXPECT_EQ(Lines{ "OK" }, f.ask("fingerprint reject"));
	EXPECT_EQ(0, f.actions.accepted.load());
}

TEST(subscribe_gets_events_and_the_pending_question)
{
	Fixture f;
	Connection connection(f.path);

	f.actions.fingerprint_pending = true;
	connection.send("subscribe\n");
	EXPECT_EQ("OK", connection.read());
	EXPECT_EQ("EVENT fingerprint 203.0.113.10 SHA256:abc", connection.read());
	connection.send("fingerprint accept\n");
	EXPECT_EQ("OK", connection.read());
	EXPECT_EQ(1, f.actions.accepted.load());
}

TEST(disconnect_replies_then_stops)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "OK" }, f.ask("disconnect"));
	EXPECT_TRUE(f.actions.disconnected.load());
}

TEST(quit_closes_without_a_reply)
{
	const Fixture f;

	EXPECT_EQ(Lines{}, f.ask("quit"));
}

TEST(anything_else_is_a_bad_command)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("bogus"));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("status now"));
	EXPECT_EQ(Lines{ "ERR line_too_long" }, f.ask(std::string(2000, 'x')));
}
