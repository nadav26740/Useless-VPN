// Runs the real vpnctl against a ControlServer with fake actions: the socket commands of
// SRD/docs/04-config-and-control.md §5, their output as text and as JSON, and exit codes.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/control_server.hpp"
#include "vpn/client/settings.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <future>
#include <mutex>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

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

/** A value that needs every kind of JSON escape: quote, backslash, control characters. */
const std::string ODD_VALUE = "/var/log/a \"b\" \\c\x01\t.log";

struct FakeActions final : public client::ControlActions
{
	std::atomic<bool> disconnected{ false };
	std::atomic<bool> full_status{ false };
	std::atomic<bool> fingerprint_pending{ false };
	std::mutex mutex;
	std::vector<std::string> asked; // every key get was asked for

	void query_status(StatusDone done) override
	{
		client::ClientStatus status;

		status.state = client::ClientState::running;
		status.transport = client::DataTransport::tcp;
		status.server = { 203, 0, 113, 10 };
		if (full_status)
		{
			status.transport = client::DataTransport::udp;
			status.tun = TunConfig{};
			status.tun->tun_ip = { 10, 8, 0, 2 };
			status.counters = { 1200, 980, 0, 1500000, 98000 };
			status.reconnects = 2;
			status.since = std::chrono::sys_days{ std::chrono::year{ 2026 } / 12 / 18 } +
			               std::chrono::hours{ 9 } + std::chrono::minutes{ 30 } +
			               std::chrono::seconds{ 5 };
			status.peer = PeerInfo{ proto::Version::v3, "0.9.6", KeyExchange::x25519mlkem768 };
		}
		done(status);
	}

	/** Knows every key of the client's registry but paths.state_file, like an older client. */
	Err get(std::string_view key, std::string& value) override
	{
		{
			const std::lock_guard lock(mutex);

			asked.emplace_back(key);
		}
		const auto settings = client::setting_descriptors();
		const bool known = std::ranges::any_of(settings, [key](const client::SettingDescriptor& one)
		                                       { return key == one.name(); });

		if (!known || "paths.state_file" == key)
		{
			return Err::invalid;
		}
		value = ("tunnel.kill_switch" == key) ? "false"
		        : ("logging.file" == key)     ? ODD_VALUE
		        : ("tunnel.dns_servers" == key)
		            ? ""
		            : "v-" + std::string(key);
		return Err::ok;
	}

	void set(std::string_view /*key*/, std::string_view value, SetDone done) override
	{
		if ("0" == value)
		{
			done(SetReply{ SetReply::Kind::invalid, "\"0\" is out of range \\ 60-3600" });
			return;
		}
		done(("busy" == value) ? SetReply{ SetReply::Kind::busy, {} } : SetReply{});
	}

	Err fingerprint(bool /*accept*/) override
	{
		return fingerprint_pending.exchange(false) ? Err::ok : Err::again;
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

	/** @brief Broadcasts "EVENT <text>" for each text, in order, on the loop's thread. */
	void broadcast(const std::vector<std::string>& events = { "state RUNNING" })
	{
		{
			const std::lock_guard lock(mutex_);

			events_.insert(events_.end(), events.begin(), events.end());
		}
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
		std::string err;

		return run(std::string("-s '") + socket + "' " + args, out, err);
	}

	/** @brief Runs vpnctl -s <socket> <args>, keeping stderr too. @return Its exit code. */
	int vpnctl(const std::string& args, std::string& out, std::string& err) const
	{
		return run(std::string("-s '") + socket + "' " + args, out, err);
	}

	/** @brief Runs vpnctl with any arguments. @return Its exit code. */
	int run(const std::string& args, std::string& out) const
	{
		std::string err;

		return run(args, out, err);
	}

	/** @brief Runs vpnctl with any arguments, keeping stdout and stderr. @return Its exit code. */
	int run(const std::string& args, std::string& out, std::string& err) const
	{
		const std::string run = std::to_string(++runs_);
		const std::string out_path = dir_.file("stdout" + run);
		const std::string err_path = dir_.file("stderr" + run);
		const std::string command = std::string("'" VPNCTL_PATH "' ") + args + " >'" + out_path +
		                            "' 2>'" + err_path + "'";
		const int status = std::system(command.c_str());

		out = test::read_text(out_path);
		err = test::read_text(err_path);
		return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}

	/** @return A path in the fixture's folder. */
	[[nodiscard]] std::string file(std::string_view name) const
	{
		return dir_.file(name);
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
		std::vector<std::string> events;
		{
			const std::lock_guard lock(mutex_);

			events.swap(events_);
		}
		for (const std::string& event : events)
		{
			server_->broadcast(event);
		}
	}

	const test::TempDir dir_;
	QuietLogger logger_;
	loop::EventLoop loop_;
	std::optional<client::ControlServer> server_;
	loop::HandlePtr<uv_async_t> wake_;
	std::atomic<bool> stopping_{ false };
	std::mutex mutex_;
	std::vector<std::string> events_; // to broadcast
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
	                      "rx_bytes=0\ntx_bytes=0\nsince=none\nprotocol=none\n"
	                      "server_version=none\nkey_exchange=none\n"),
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

namespace
{

/** Every event of SRD/docs/04-config-and-control.md §4, one the vpnctl doesn't know, and odd text. */
const std::vector<std::string> EVENTS{
	"state RUNNING",
	"fingerprint 203.0.113.10 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
	"transport tcp fallback PROBE_TIMEOUT",
	"transport udp udp_enabled",
	"setting tunnel.udp_enabled applied",
	"setting tunnel.udp_enabled rejected the server said \"no\" \\ twice",
	"reconnect 1500 connection lost",
	"state",
	"reconnect soon connection lost",
	"future thing 1 2",
};

/** The JSON lines of EVENTS, in order. */
const std::string EVENTS_JSON =
    R"({"event":"state","state":"RUNNING"})" "\n"
    R"({"event":"fingerprint","server":"203.0.113.10","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"})" "\n"
    R"({"event":"transport","transport":"tcp","reason":"fallback PROBE_TIMEOUT"})" "\n"
    R"({"event":"transport","transport":"udp","reason":"udp_enabled"})" "\n"
    R"({"event":"setting","key":"tunnel.udp_enabled","result":"applied","reason":""})" "\n"
    R"({"event":"setting","key":"tunnel.udp_enabled","result":"rejected","reason":"the server said \"no\" \\ twice"})" "\n"
    R"({"event":"reconnect","delay_ms":1500,"reason":"connection lost"})" "\n"
    R"({"event":"state","text":""})" "\n"
    R"({"event":"reconnect","text":"soon connection lost"})" "\n"
    R"({"event":"future","text":"thing 1 2"})" "\n";

/**
 * @brief Runs vpnctl <format> watch, broadcasts EVENTS once it is subscribed, and stops the
 *        client once the last one was printed.
 * @param out Receives what vpnctl printed.
 * @return Its exit code.
 */
int watch_events(Fixture& f, const std::string& format, std::string& out)
{
	std::string err;
	std::future<int> watching =
	    std::async(std::launch::async, [&] { return f.vpnctl(format + " watch", out, err); });
	const std::filesystem::path printed = f.file("stdout1");
	const auto printed_text = [&]
	{ return std::filesystem::exists(printed) ? test::read_text(printed) : std::string(); };

	// The subscription may not be there yet: broadcast until vpnctl printed an event.
	for (int i = 0; 500 > i && printed_text().empty(); ++i)
	{
		f.broadcast();
		(void)::poll(nullptr, 0, 10);
	}
	f.broadcast(EVENTS);
	for (int i = 0; 500 > i && std::string::npos == printed_text().find("future"); ++i)
	{
		(void)::poll(nullptr, 0, 10);
	}
	f.close();
	const int code = watching.get();

	EXPECT_EQ(std::string(), err);
	return code;
}

/** @return The text `vpnctl get` without a key prints for FakeActions, in text or as JSON. */
std::string all_settings(bool json)
{
	std::string text;

	for (const client::SettingDescriptor& setting : client::setting_descriptors())
	{
		const std::string key = setting.name();
		const std::string value = ("tunnel.kill_switch" == key)   ? "false"
		                          : ("logging.file" == key)       ? ODD_VALUE
		                          : ("tunnel.dns_servers" == key) ? ""
		                                                          : "v-" + key;

		if ("paths.state_file" == key)
		{
			continue; // the fake answers unknown_key
		}
		if (!json)
		{
			text += key + "=" + value + "\n";
		}
		else if ("logging.file" == key)
		{
			text += R"(,"logging.file":"/var/log/a \"b\" \\c\u0001\u0009.log")";
		}
		else
		{
			text += ",\"" + key + "\":\"" + value + "\"";
		}
	}
	return json ? R"({"settings":{)" + text.substr(1) + "}}\n" : text;
}

/** @brief A socket file nobody listens on: connect() gets ECONNREFUSED. */
void make_dead_socket(const std::string& path)
{
	sockaddr_un address{};
	const UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));

	address.sun_family = AF_UNIX;
	std::ranges::copy(path, address.sun_path);
	ASSERT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
}

} // namespace

TEST(json_status)
{
	Fixture f;
	std::string out;
	std::string err;

	ASSERT_EQ(0, f.vpnctl("--format=json status", out, err));
	ASSERT_EQ(std::string(R"({"state":"RUNNING","transport":"tcp","tun_ip":null,"tun_ip6":null,)"
	                      R"("server":"203.0.113.10","rx_packets":0,"tx_packets":0,"dropped":0,)"
	                      R"("reconnects":0,"rx_bytes":0,"tx_bytes":0,"since":null,)"
	                      R"("protocol":null,"server_version":null,"key_exchange":null})" "\n"),
	          out);
	ASSERT_EQ(std::string(), err);
	f.actions.full_status = true;
	ASSERT_EQ(0, f.run("--format=json -s '" + f.socket + "' status", out, err)); // either order
	ASSERT_EQ(std::string(R"({"state":"RUNNING","transport":"udp","tun_ip":"10.8.0.2/24",)"
	                      R"("tun_ip6":null,"server":"203.0.113.10","rx_packets":1200,)"
	                      R"("tx_packets":980,"dropped":0,"reconnects":2,"rx_bytes":1500000,)"
	                      R"("tx_bytes":98000,"since":"2026-12-18T09:30:05Z","protocol":3,)"
	                      R"("server_version":"0.9.6","key_exchange":"x25519mlkem768"})" "\n"),
	          out);
	ASSERT_EQ(0, f.vpnctl("--format=text status", out)); // the default, said out loud
	ASSERT_TRUE(out.starts_with("state=RUNNING\ntransport=udp\ntun_ip=10.8.0.2/24\n"));
	ASSERT_TRUE(out.ends_with("\nsince=2026-12-18T09:30:05Z\nprotocol=3\nserver_version=0.9.6\n"
	                          "key_exchange=x25519mlkem768\n"));
}

TEST(json_get_set_fingerprint_disconnect)
{
	Fixture f;
	std::string out;
	std::string err;

	EXPECT_EQ(0, f.vpnctl("--format=json get tunnel.kill_switch", out, err));
	EXPECT_EQ(std::string(R"({"key":"tunnel.kill_switch","value":"false"})" "\n"), out);
	EXPECT_EQ(0, f.vpnctl("--format=json get logging.file", out, err));
	EXPECT_EQ(std::string(R"({"key":"logging.file","value":"/var/log/a \"b\" \\c\u0001\u0009.log"})"
	                      "\n"),
	          out);
	EXPECT_EQ(0, f.vpnctl("--format=json set tunnel.rekey_interval_s 600", out, err));
	EXPECT_EQ(std::string("{\"ok\":true}\n"), out);
	f.actions.fingerprint_pending = true;
	EXPECT_EQ(0, f.vpnctl("--format=json fingerprint accept", out, err));
	EXPECT_EQ(std::string("{\"ok\":true}\n"), out);
	f.actions.fingerprint_pending = true;
	EXPECT_EQ(0, f.vpnctl("--format=json fingerprint reject", out, err));
	EXPECT_EQ(std::string("{\"ok\":true}\n"), out);
	EXPECT_EQ(0, f.vpnctl("--format=json disconnect", out, err));
	EXPECT_EQ(std::string("{\"ok\":true}\n"), out);
	EXPECT_TRUE(f.actions.disconnected.load());
	EXPECT_EQ(std::string(), err);
}

TEST(json_refusals_exit_1_with_the_client_code)
{
	Fixture f;
	std::string out;
	std::string err;

	EXPECT_EQ(1, f.vpnctl("--format=json get tunnel.nope", out, err));
	EXPECT_EQ(std::string(R"({"error":"unknown_key","text":""})" "\n"), out);
	EXPECT_EQ(1, f.vpnctl("--format=json set tunnel.rekey_interval_s 0", out, err));
	EXPECT_EQ(std::string(R"({"error":"invalid","text":"\"0\" is out of range \\ 60-3600"})" "\n"),
	          out);
	EXPECT_EQ(1, f.vpnctl("--format=json set tunnel.udp_enabled busy", out, err));
	EXPECT_EQ(std::string(R"({"error":"busy","text":""})" "\n"), out);
	EXPECT_EQ(1, f.vpnctl("--format=json fingerprint accept", out, err));
	EXPECT_EQ(std::string(R"({"error":"no_pending_fingerprint","text":""})" "\n"), out);
	EXPECT_EQ(std::string(), err);

	EXPECT_EQ(1, f.vpnctl("set tunnel.rekey_interval_s 0", out, err)); // text: unchanged
	EXPECT_EQ(std::string(), out);
	EXPECT_EQ(std::string("vpnctl: invalid \"0\" is out of range \\ 60-3600\n"), err);
}

TEST(json_failures_to_reach_the_client_exit_2)
{
	const Fixture f;
	const std::string missing = f.file("missing.sock");
	const std::string dead = f.file("dead.sock");
	const std::string locked = f.file("locked");
	const std::string too_long(200, 'x');
	std::string out;
	std::string err;

	make_dead_socket(dead);
	EXPECT_EQ(2, f.run("--format=json -s '" + missing + "' status", out, err));
	EXPECT_EQ(std::string(R"({"error":"not_running","text":"can't connect to )") + missing +
	              ": No such file or directory\"}\n",
	          out);
	EXPECT_EQ(std::string(), err);
	EXPECT_EQ(2, f.run("--format=json -s '" + dead + "' get", out, err)); // ECONNREFUSED
	EXPECT_EQ(std::string(R"({"error":"not_running","text":"can't connect to )") + dead +
	              ": Connection refused\"}\n",
	          out);
	EXPECT_EQ(2, f.run("--format=json -s '" + too_long + "' watch", out, err));
	EXPECT_EQ(std::string(R"({"error":"io","text":"socket path is too long: )") + too_long + "\"}\n",
	          out);
	EXPECT_EQ(2, f.vpnctl("--format=json set tunnel.kill_switch 'a b'", out, err));
	EXPECT_EQ(std::string(R"({"error":"usage","text":"an argument is empty or holds whitespace"})"
	                      "\n"),
	          out);
	EXPECT_EQ(std::string(), err);
	if (0 != ::geteuid()) // root passes every permission check
	{
		ASSERT_EQ(0, ::mkdir(locked.c_str(), 0));
		EXPECT_EQ(2, f.run("--format=json -s '" + locked + "/control.sock' status", out, err));
		EXPECT_TRUE(out.starts_with(R"({"error":"no_access","text":"can't connect to )"));
		EXPECT_TRUE(out.ends_with(": Permission denied\"}\n"));
		EXPECT_EQ(std::string(), err);
		EXPECT_EQ(0, ::chmod(locked.c_str(), 0700)); // so the folder can be removed
	}
}

TEST(json_usage_errors_exit_2)
{
	const Fixture f;
	std::string out;
	std::string err;

	for (const char* args : { "--format=json set tunnel.kill_switch", "--format=json status now",
	                          "--format=json fingerprint maybe", "--format=json get a b",
	                          "--format=json frobnicate", "--format=json",
	                          "--format=json --format=json status",
	                          "--format=json -s /tmp/a.sock -s /tmp/b.sock status" })
	{
		EXPECT_EQ(2, f.run(args, out, err));
		EXPECT_EQ(std::string(R"({"error":"usage","text":""})" "\n"), out);
		EXPECT_TRUE(err.starts_with("usage:\n"));
	}
	for (const char* args : { "--format=xml status", "--format status", "--format= status",
	                          "status --format=json" })
	{
		EXPECT_EQ(2, f.run(args, out, err)); // no JSON was asked for: text
		EXPECT_EQ(std::string(), out);
		EXPECT_TRUE(err.starts_with("usage:\n"));
	}
}

TEST(get_without_a_key_reads_every_setting)
{
	Fixture f;
	std::string out;
	std::string err;
	std::vector<std::string> registry;

	for (const client::SettingDescriptor& setting : client::setting_descriptors())
	{
		registry.push_back(setting.name());
	}
	ASSERT_EQ(0, f.vpnctl("get", out, err));
	EXPECT_EQ(all_settings(false), out);
	EXPECT_EQ(std::string(), err);
	{
		const std::lock_guard lock(f.actions.mutex);

		// vpnctl's list is the client's, in the same order: it asked for each key once.
		EXPECT_TRUE(registry == f.actions.asked);
		f.actions.asked.clear();
	}
	ASSERT_EQ(0, f.vpnctl("--format=json get", out, err));
	EXPECT_EQ(all_settings(true), out);
	EXPECT_EQ(std::string(), err);
	const std::lock_guard lock(f.actions.mutex);

	EXPECT_TRUE(registry == f.actions.asked);
}

TEST(json_watch_prints_one_object_per_event)
{
	Fixture f;
	std::string out;

	ASSERT_EQ(0, watch_events(f, "--format=json", out));
	ASSERT_TRUE(out.ends_with(EVENTS_JSON));
	ASSERT_TRUE(out.starts_with(R"({"event":"state","state":"RUNNING"})" "\n"));
}

TEST(text_watch_prints_events_as_they_are)
{
	Fixture f;
	std::string out;
	std::string expected;

	for (const std::string& event : EVENTS)
	{
		expected += event + "\n";
	}
	ASSERT_EQ(0, watch_events(f, "", out));
	ASSERT_TRUE(out.ends_with(expected));
}

#endif // VPNCTL_PATH
