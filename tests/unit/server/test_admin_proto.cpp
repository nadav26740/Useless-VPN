// The admin socket (SRD/docs/10-server-config-and-admin.md §6): every command against fake actions.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/line_proto.hpp"
#include "vpn/server/admin_server.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <optional>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>

using namespace vpn;
using server::AdminServer;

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

crypto::PublicKey key_of(std::uint8_t byte)
{
	crypto::PublicKey key{};

	key.fill(byte);
	return key;
}

/** Answers like a server with two sessions and two users. Runs on the loop's thread. */
struct FakeActions final : public server::AdminActions
{
	std::atomic<bool> reload_fails{ false };
	std::atomic<bool> shut_down{ false };
	std::atomic<int> kicks{ 0 };

	void query_status(StatusDone done) override
	{
		done({ "RUNNING", 2, 4, 1, 7, 10, 20, 3 });
	}

	void query_sessions(SessionsDone done) override
	{
		server::worker::SessionRow tcp{ "alice", key_of(1), { 10, 8, 0, 2 }, std::nullopt,
			                            "192.0.2.7:40000", server::Transport::tcp,
			                            std::chrono::system_clock::time_point{}, 5, 6 };
		server::worker::SessionRow udp = tcp;

		udp.name = "bob";
		udp.client = { proto::Version::v3, "0.9.6", KeyExchange::x25519mlkem768 };
		udp.tun_ip = { 10, 8, 0, 3 };
		udp.tun_ip6 = TunIp6{ { 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3 }, 64 };
		udp.transport = server::Transport::udp;
		done({ tcp, udp });
	}

	bool kick(const crypto::PublicKey& key) override
	{
		++kicks;
		return key_of(1) == key;
	}

	Err reload(std::size_t& users, FileError& error) override
	{
		if (reload_fails)
		{
			error = { 3, "bad key" };
			return Err::protocol;
		}
		users = 2;
		return Err::ok;
	}

	Err create_user(std::string_view name, server::CreatedUser& out, std::string& reason) override
	{
		if ("taken" == name)
		{
			return Err::busy;
		}
		if ("broken" == name)
		{
			reason = "disk full";
			return Err::io;
		}
		if ("alice" != name)
		{
			return Err::invalid;
		}
		out = { "/b/alice.bundle", "SHA256:abc" };
		return Err::ok;
	}

	Err delete_user(std::string_view name, std::string& reason) override
	{
		if ("stuck" == name)
		{
			reason = "read-only";
			return Err::io;
		}
		return ("alice" == name) ? Err::ok : Err::invalid;
	}

	std::vector<std::string> list_users() override
	{
		return { "name=alice fp=SHA256:a pinned=none online=yes tun_ip=10.8.0.2",
			     "name=bob fp=SHA256:b pinned=10.8.0.9 online=no tun_ip=none" };
	}

	void shutdown() override
	{
		shut_down = true;
	}
};

/** An admin server whose loop runs in a thread. */
class Fixture
{
public:
	Fixture()
	{
		admin_.emplace(loop_, actions, logger_);
		std::string error;

		ASSERT_EQ(Err::ok, admin_->bind(path, error));
		ASSERT_EQ(Err::ok, admin_->listen());
		stop_ = loop::make_handle<uv_async_t>(
		    [this](uv_async_t* handle)
		    {
			    return uv_async_init(loop_.get(), handle, [](uv_async_t* async) noexcept
			                         { static_cast<Fixture*>(async->data)->release(); });
		    });
		stop_->data = this;
		thread_ = std::thread([this] { loop_.run(); });
	}

	~Fixture()
	{
		if (thread_.joinable())
		{
			uv_async_send(stop_.get());
			thread_.join();
		}
	}

	Fixture(const Fixture&) = delete;
	Fixture& operator=(const Fixture&) = delete;

	/** @brief Sends one line on a new connection. @return Every reply line until the server closes. */
	std::vector<std::string> ask(std::string_view command) const
	{
		sockaddr_un address{};
		UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
		const timeval timeout{ 10, 0 };
		const std::string text = std::string(command) + "\n";

		address.sun_family = AF_UNIX;
		std::ranges::copy(path, address.sun_path);
		EXPECT_EQ(0, ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
		(void)::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
		EXPECT_EQ(static_cast<ssize_t>(text.size()), ::send(fd.get(), text.data(), text.size(), MSG_NOSIGNAL));
		(void)::shutdown(fd.get(), SHUT_WR); // replies still come; then the server closes

		line::Reader reader;
		std::vector<std::string> lines;

		for (;;)
		{
			std::string_view line;

			while (Err::ok == reader.next(line))
			{
				lines.emplace_back(line);
			}
			const std::span<char> space = reader.space();
			const ssize_t size = ::recv(fd.get(), space.data(), space.size(), 0);

			if (0 > size && EINTR == errno)
			{
				continue;
			}
			if (0 >= size)
			{
				return lines;
			}
			reader.commit(static_cast<std::size_t>(size));
		}
	}

	FakeActions actions;

private:
	void release() noexcept
	{
		admin_.reset();
		stop_.reset();
	}

	const test::TempDir dir_;
	QuietLogger logger_;
	loop::EventLoop loop_;
	std::optional<AdminServer> admin_;
	loop::HandlePtr<uv_async_t> stop_;
	std::thread thread_;

public:
	const std::string path = dir_.file("admin.sock");
};

using Lines = std::vector<std::string>;

} // namespace

TEST(status_has_every_field)
{
	const Fixture f;

	ASSERT_EQ(Lines{ "OK state=RUNNING sessions=2 max=4 pending=1 uptime_s=7 rx_packets=10 "
	                 "tx_packets=20 dropped=3" },
	          f.ask("status"));
}

TEST(sessions_is_a_counted_list)
{
	const Fixture f;
	const Lines lines = f.ask("sessions");
	const std::string fp = keyfile::fingerprint(key_of(1));

	ASSERT_EQ(3U, lines.size());
	EXPECT_EQ("OK count=2", lines[0]);
	EXPECT_EQ("ROW name=alice fp=" + fp + " tun_ip=10.8.0.2 tun_ip6=none peer=192.0.2.7:40000 " +
	              "transport=tcp since=1970-01-01T00:00:00Z rx=5 tx=6 protocol=2 version=none "
	              "key_exchange=x25519",
	          lines[1]);
	EXPECT_EQ("ROW name=bob fp=" + fp + " tun_ip=10.8.0.3 tun_ip6=fd00:8::3 peer=192.0.2.7:40000 " +
	              "transport=udp since=1970-01-01T00:00:00Z rx=5 tx=6 protocol=3 version=0.9.6 "
	              "key_exchange=x25519mlkem768",
	          lines[2]);
}

TEST(kick_finds_the_key_or_says_not_found)
{
	const Fixture f;
	std::string known;
	std::string unknown;

	keyfile::append_key(known, key_of(1));
	keyfile::append_key(unknown, key_of(2));
	EXPECT_EQ(Lines{ "OK" }, f.ask("kick " + known));
	EXPECT_EQ(Lines{ "ERR not_found" }, f.ask("kick " + unknown));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("kick not-base64"));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("kick"));
	EXPECT_EQ(2, f.actions.kicks.load()); // the bad ones never reach the server
}

TEST(reload_reports_users_or_the_bad_line)
{
	Fixture f;

	EXPECT_EQ(Lines{ "OK users=2" }, f.ask("reload"));
	f.actions.reload_fails = true;
	EXPECT_EQ(Lines{ "ERR invalid 3 bad key" }, f.ask("reload"));
}

TEST(create_user_replies)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "OK bundle=/b/alice.bundle fingerprint=SHA256:abc" }, f.ask("create_user alice"));
	EXPECT_EQ(Lines{ "ERR exists" }, f.ask("create_user taken"));
	EXPECT_EQ(Lines{ "ERR invalid_name" }, f.ask("create_user Bad!"));
	EXPECT_EQ(Lines{ "ERR io disk full" }, f.ask("create_user broken"));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("create_user"));
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("create_user a b"));
}

TEST(delete_user_replies)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "OK" }, f.ask("delete_user alice"));
	EXPECT_EQ(Lines{ "ERR not_found" }, f.ask("delete_user ghost"));
	EXPECT_EQ(Lines{ "ERR io read-only" }, f.ask("delete_user stuck"));
}

TEST(list_users_is_a_counted_list)
{
	const Fixture f;

	EXPECT_EQ((Lines{ "OK count=2", "ROW name=alice fp=SHA256:a pinned=none online=yes tun_ip=10.8.0.2",
	                  "ROW name=bob fp=SHA256:b pinned=10.8.0.9 online=no tun_ip=none" }),
	          f.ask("list_users"));
}

TEST(shutdown_replies_then_stops)
{
	const Fixture f;

	EXPECT_EQ(Lines{ "OK" }, f.ask("shutdown"));
	EXPECT_TRUE(f.actions.shut_down.load());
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
	EXPECT_EQ(Lines{ "ERR bad_command" }, f.ask("STATUS"));
}
