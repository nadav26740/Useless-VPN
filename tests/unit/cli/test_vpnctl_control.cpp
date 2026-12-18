// Runs the real vpnctl against a ControlServer with fake actions: the socket commands of
// SRD/docs/04-config-and-control.md §5, their output and exit codes.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/control_server.hpp"

#include <atomic>
#include <filesystem>
#include <future>
#include <optional>
#include <poll.h>
#include <sys/wait.h>
#include <thread>

#ifdef VPNCTL_PATH

using namespace vpn;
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

struct FakeActions final : public client::ControlActions
{
	std::atomic<bool> disconnected{ false };

	void query_status(StatusDone done) override
	{
		client::ClientStatus status;

		status.state = client::ClientState::running;
		status.transport = client::DataTransport::tcp;
		status.server = { 203, 0, 113, 10 };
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

	void set(std::string_view /*key*/, std::string_view value, SetDone done) override
	{
		done(("0" == value) ? SetReply{ SetReply::Kind::invalid, "out of range" } : SetReply{});
	}

	Err fingerprint(bool /*accept*/) override
	{
		return Err::again;
	}

	[[nodiscard]] std::optional<std::string> pending_event() const override
	{
		return std::nullopt;
	}

	void disconnect() override
	{
		disconnected = true;
	}
};

/** A control server on a loop thread. Its events and its end are asked for through an async. */
class Fixture
{
public:
	Fixture()
	{
		server_.emplace(loop_, actions, logger_);
		std::string error;

		ASSERT_EQ(Err::ok, server_->open(socket, {}, error));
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
		close();
	}

	Fixture(const Fixture&) = delete;
	Fixture& operator=(const Fixture&) = delete;

	/** @brief Broadcasts "EVENT state RUNNING" on the loop's thread. */
	void broadcast()
	{
		uv_async_send(wake_.get());
	}

	/** @brief Closes the server and its connections, and ends the loop. */
	void close()
	{
		if (thread_.joinable())
		{
			stopping_ = true;
			uv_async_send(wake_.get());
			thread_.join();
		}
	}

	/** @brief Runs vpnctl -s <socket> <args>. @return Its exit code. */
	int vpnctl(const std::string& args, std::string& out) const
	{
		return run(std::string("-s '") + socket + "' " + args, out);
	}

	/** @brief Runs vpnctl with any arguments. @return Its exit code. */
	int run(const std::string& args, std::string& out) const
	{
		const std::string out_path = dir_.file("stdout" + std::to_string(++runs_));
		const std::string command =
		    std::string("'" VPNCTL_PATH "' ") + args + " >'" + out_path + "' 2>/dev/null";
		const int status = std::system(command.c_str());

		out = test::read_text(out_path);
		return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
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
		server_->broadcast("state RUNNING");
	}

	const test::TempDir dir_;
	QuietLogger logger_;
	loop::EventLoop loop_;
	std::optional<client::ControlServer> server_;
	loop::HandlePtr<uv_async_t> wake_;
	std::atomic<bool> stopping_{ false };
	std::thread thread_;
	mutable std::atomic<int> runs_{ 0 };

public:
	const std::string socket = dir_.file("control.sock");
};

} // namespace

TEST(status_prints_one_field_per_line)
{
	const Fixture f;
	std::string out;

	ASSERT_EQ(0, f.vpnctl("status", out));
	ASSERT_EQ(std::string("state=RUNNING\ntransport=tcp\ntun_ip=none\ntun_ip6=none\n"
	                      "server=203.0.113.10\nrx_packets=0\ntx_packets=0\ndropped=0\nreconnects=0\n"
	                      "rx_bytes=0\ntx_bytes=0\nsince=none\n"),
	          out);
}

TEST(get_and_set)
{
	const Fixture f;
	std::string out;

	EXPECT_EQ(0, f.vpnctl("get tunnel.kill_switch", out));
	EXPECT_EQ(std::string("tunnel.kill_switch=false\n"), out);
	EXPECT_EQ(1, f.vpnctl("get tunnel.nope", out)); // ERR unknown_key
	EXPECT_EQ(0, f.vpnctl("set tunnel.rekey_interval_s 600", out));
	EXPECT_EQ(std::string(), out);
	EXPECT_EQ(1, f.vpnctl("set tunnel.rekey_interval_s 0", out));
}

TEST(fingerprint_and_disconnect)
{
	const Fixture f;
	std::string out;

	EXPECT_EQ(1, f.vpnctl("fingerprint accept", out)); // ERR no_pending_fingerprint
	EXPECT_EQ(0, f.vpnctl("disconnect", out));
	EXPECT_TRUE(f.actions.disconnected.load());
}

TEST(usage_errors_exit_2)
{
	const Fixture f;
	std::string out;

	EXPECT_EQ(2, f.vpnctl("set tunnel.kill_switch", out));
	EXPECT_EQ(2, f.vpnctl("status now", out));
	EXPECT_EQ(2, f.vpnctl("fingerprint maybe", out));
	EXPECT_EQ(2, f.run("-s /nonexistent/control.sock status", out)); // no client
	EXPECT_EQ(2, f.vpnctl("keygen key", out));                       // offline: no -s
}

TEST(watch_prints_events_until_the_client_stops)
{
	Fixture f;
	std::string out;
	std::future<int> watching = std::async(std::launch::async, [&] { return f.vpnctl("watch", out); });

	const std::filesystem::path printed = std::filesystem::path(f.socket).parent_path() / "stdout1";

	// The subscription may not be there yet: broadcast until vpnctl printed an event.
	for (int i = 0; 500 > i; ++i)
	{
		f.broadcast();
		(void)::poll(nullptr, 0, 10);
		if (std::filesystem::exists(printed) && 0 < std::filesystem::file_size(printed))
		{
			break;
		}
	}
	f.close();
	ASSERT_EQ(0, watching.get());
	ASSERT_TRUE(out.starts_with("state RUNNING\n"));
}

#endif // VPNCTL_PATH
