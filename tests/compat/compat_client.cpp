/**
 * @file compat_client.cpp
 * @brief The client's real network code against a running vpn-server, for the compatibility tests
 *        (SRD/docs/08-testing.md §2d).
 *
 * tests/compat/build_old.sh compiles this same file with the sources of an old release, so that
 * the old client goes through the same steps. It may therefore use only what v0.5.0 has too, and
 * must ask with __has_include for anything newer.
 *
 * Usage: compat_client <client.conf> [--refused]
 *        compat_client --key-exchange     prints the best one that this machine's OpenSSL has
 *
 * It reads the configuration that `vpnctl import` made, and uses a socket pair as tun0. The server
 * runs with --no-tun, so it answers pings to its tunnel address. With --refused, the server must
 * say AUTH_FAILED. Exit code: 0 when every step worked, 1 otherwise, 2 for a usage error.
 */
#include "vpn/client/net_engine.hpp"
#include "vpn/client/settings.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/unique_fd.hpp"

#if __has_include("vpn/hello.hpp")
#include "vpn/hello.hpp"
#include "vpn/key_exchange.hpp"
#define COMPAT_HAS_PEER_INFO // SessionEstablished says which server it is
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <format>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace
{

using namespace vpn;
namespace net = client::net;

using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;

constexpr int WAIT_MS = 10000;
constexpr int IDLE_MS = 4000;                // above dead_ms, and enough for some rekeys
constexpr std::uint32_t REKEY_INTERVAL_S = 1; // run.sh checks that the server saw them
constexpr TunConfig::Ip4 SERVER_TUN_IP{ 10, 8, 0, 1 };
constexpr std::size_t IP4_HEADER = 20;
constexpr std::uint8_t ICMP = 1;
constexpr std::uint8_t ICMP_ECHO_REQUEST = 8;
constexpr std::uint8_t ICMP_ECHO_REPLY = 0;

/** Writes the client's log to stderr. */
struct StderrLogger final : public Logger
{
	[[nodiscard]] bool enabled(LogLevel /*level*/) const noexcept override
	{
		return true;
	}

	void write(LogLevel /*level*/, std::string_view message) noexcept override
	{
		try
		{
			std::cerr << message << "\n";
		}
		catch (const std::exception&)
		{
			return;
		}
	}
};

/** @return Timings that let HEARTBEAT and the timeouts happen within the test. */
client::NetTimings short_timings()
{
	client::NetTimings timings;

	timings.quiet_ms = 300;
	timings.dead_ms = 1500;
	timings.rekey_probe_ms = 200;
	timings.tick_ms = 50;
	return timings;
}

/** @brief Writes the Internet checksum (RFC 1071) of [from, to) at offset `at`, which holds 0. */
void add_checksum(Bytes& packet, std::size_t from, std::size_t to, std::size_t at)
{
	std::uint32_t sum = 0;

	for (std::size_t i = from; to > i; i += 2) // both parts have an even size
	{
		sum += (std::uint32_t{ packet[i] } << 8) | packet[i + 1];
	}
	while (0xFFFF < sum)
	{
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	packet[at] = static_cast<std::uint8_t>(~sum >> 8);
	packet[at + 1] = static_cast<std::uint8_t>(~sum);
}

/**
 * @return An ICMP echo request to the server's tunnel address. The checksums matter only to a real
 *         kernel (tests/docker): the server's --no-tun mode answers without looking at them.
 */
Bytes echo_request(const TunConfig::Ip4& source, std::uint8_t sequence)
{
	Bytes packet(IP4_HEADER + 16, 0);

	packet[0] = 0x45;
	packet[3] = static_cast<std::uint8_t>(packet.size());
	packet[8] = 64;
	packet[9] = ICMP;
	std::ranges::copy(source, packet.begin() + 12);
	std::ranges::copy(SERVER_TUN_IP, packet.begin() + 16);
	packet[IP4_HEADER] = ICMP_ECHO_REQUEST;
	packet[IP4_HEADER + 7] = sequence;
	add_checksum(packet, 0, IP4_HEADER, 10);
	add_checksum(packet, IP4_HEADER, packet.size(), IP4_HEADER + 2);
	return packet;
}

/** @brief Ends the run when a step failed. */
void require(bool done, const std::string& step)
{
	if (!done)
	{
		throw std::runtime_error(step);
	}
	std::cout << "  ok    " << step << "\n";
}

/** The network thread's engine, run on this thread, with a socket pair as tun0. */
class Client
{
public:
	Client()
	{
		std::array<int, 2> ends{};

		if (Err::ok != engine_->start() ||
		    Err::ok != bridge_.events.attach(loop_, [this](net::Event event)
		                                     { events_.push_back(std::move(event)); }) ||
		    0 != ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()))
		{
			throw std::runtime_error("can't start the client's engine");
		}
		tun_.reset(ends[0]);
		kernel_.reset(ends[1]);
	}

	~Client()
	{
		bridge_.events.detach();
		engine_.reset();
		while (0 != uv_run(loop_.get(), UV_RUN_DEFAULT))
		{
		}
	}

	Client(const Client&) = delete;
	Client& operator=(const Client&) = delete;

	void send(net::Command command)
	{
		if (Err::ok != bridge_.commands.send(std::move(command)))
		{
			throw std::runtime_error("the client's engine takes no commands");
		}
	}

	/** @brief Starts forwarding packets. */
	void start_data()
	{
		send(net::StartData{ tun_.get(), false });
	}

	/** @brief Runs the loop until `done` or the time is up. @return done(). */
	bool run_until(const std::function<bool()>& done, int wait_ms = WAIT_MS)
	{
		const auto end = Clock::now() + std::chrono::milliseconds(wait_ms);

		while (Clock::now() < end)
		{
			(void)uv_run(loop_.get(), UV_RUN_NOWAIT);
			if (done())
			{
				return true;
			}
			(void)::poll(nullptr, 0, 1);
		}
		return false;
	}

	/** @return The last event of a kind, or nullptr. */
	template <class Kind>
	[[nodiscard]] const Kind* last() const
	{
		for (auto it = events_.rbegin(); events_.rend() != it; ++it)
		{
			if (const auto* const found = std::get_if<Kind>(&*it))
			{
				return found;
			}
		}
		return nullptr;
	}

	template <class Kind>
	const Kind* wait_for()
	{
		(void)run_until([this] { return nullptr != last<Kind>() || ended(); });
		return last<Kind>();
	}

	/** @return Whether the session is over. */
	[[nodiscard]] bool ended() const
	{
		return nullptr != last<net::ConnectionLost>() || nullptr != last<net::Fatal>();
	}

	/** @brief Pings the server through the tunnel. @return Whether every ping was answered. */
	bool ping(const TunConfig::Ip4& ip, int count = 5)
	{
		for (int i = 0; count > i; ++i)
		{
			const std::uint8_t sequence = ++sequence_;
			const Bytes request = echo_request(ip, sequence);

			// START_DATA may still be on its way, so the packet goes out until it is answered.
			if (!run_until(
			        [&]
			        {
				        (void)::send(kernel_.get(), request.data(), request.size(), 0);
				        return answered(sequence) || ended();
			        }) ||
			    ended())
			{
				return false;
			}
		}
		return true;
	}

	/**
	 * @brief Changes tunnel.udp_enabled and waits for the result. A running rekey makes the client
	 *        say busy: then it asks again.
	 * @return Whether it worked.
	 */
	bool set_udp(bool on)
	{
		const net::SettingResult* result = nullptr;

		for (int tries = 0; 20 > tries; ++tries)
		{
			result = ask_udp(on);
			if (nullptr == result || result->applied || !result->reason.starts_with("busy"))
			{
				break;
			}
			(void)run_until([this] { return ended(); }, 100);
		}
		const net::TransportChanged* const moved = last<net::TransportChanged>();

		return nullptr != result && result->applied && nullptr != moved &&
		       (on ? client::DataTransport::udp : client::DataTransport::tcp) == moved->transport;
	}

private:
	/** @brief Sends the change once. @return The answer, or nullptr. */
	const net::SettingResult* ask_udp(bool on)
	{
		std::erase_if(events_, [](const net::Event& event)
		              { return std::holds_alternative<net::SettingResult>(event); });
		send(net::ApplySetting{ "tunnel.udp_enabled", on ? "true" : "false" });
		return wait_for<net::SettingResult>();
	}

	/** @return Whether the reply to that ping is among the packets that wait. */
	bool answered(std::uint8_t sequence)
	{
		Bytes packet(4096);

		for (ssize_t size = 0; 0 < (size = ::recv(kernel_.get(), packet.data(), packet.size(), 0));)
		{
			if (IP4_HEADER + 8 <= static_cast<std::size_t>(size) && ICMP == packet[9] &&
			    ICMP_ECHO_REPLY == packet[IP4_HEADER] && sequence == packet[IP4_HEADER + 7])
			{
				return true;
			}
		}
		return false;
	}

	loop::EventLoop loop_;
	StderrLogger logger_;
	client::NetBridge bridge_;
	std::unique_ptr<client::NetEngine> engine_ =
	    std::make_unique<client::NetEngine>(loop_, bridge_, logger_, short_timings());
	std::vector<net::Event> events_;
	UniqueFd tun_;    // the engine's end
	UniqueFd kernel_; // the kernel's end of the fake tun0
	std::uint8_t sequence_ = 0;
};

/** @return CONNECT for the server in a client.conf, with its known_hosts entry. */
net::Connect connect_command(const std::string& path)
{
	client::FileConfigStore store(path);
	client::SettingsManager manager(store);
	FileError error;
	net::Connect command;

	if (Err::ok != manager.load(error))
	{
		throw std::runtime_error("can't read " + path);
	}
	command.settings = manager.settings();
	command.key_owner = ::geteuid();

	const TunConfig::Ip4& ip = command.settings.server_ip;

	if (Err::ok != keyfile::find_known_host(command.settings.known_hosts,
	                                        std::format("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
	                                        command.host_key) ||
	    !command.host_key)
	{
		throw std::runtime_error("the bundle gave no known_hosts entry");
	}
	return command;
}

/** @brief Checks that the server refuses the client's key, and that the client believes it. */
void run_refused(const std::string& config)
{
	Client client;

	client.send(connect_command(config));
	const net::Fatal* const fatal = client.wait_for<net::Fatal>();

	require(nullptr != fatal && std::string::npos != fatal->reason.find("AUTH_FAILED"),
	        "a removed user gets AUTH_FAILED");
}

/** @brief One session through everything that the protocol can do. */
void run_session(const std::string& config)
{
	Client client;
	net::Connect connect = connect_command(config);

	connect.settings.udp_enabled = false;
	connect.settings.rekey_interval_s = REKEY_INTERVAL_S;
	client.send(std::move(connect));
	const net::SessionEstablished* const up = client.wait_for<net::SessionEstablished>();

	require(nullptr != up, "login");
#ifdef COMPAT_HAS_PEER_INFO
	std::cout << "protocol=" << static_cast<unsigned>(up->server.protocol) << "\n"
	          << "key_exchange=" << to_string(up->server.key_exchange) << "\n";
#endif
	const TunConfig::Ip4 ip = up->config.tun_ip;

	client.start_data();
	require(client.ping(ip), "data over TCP");
	require(client.set_udp(true), "switch to UDP");
	require(client.ping(ip), "data over UDP");
	(void)client.run_until([&client] { return client.ended(); }, IDLE_MS);
	require(!client.ended(), "an idle session stays up (HEARTBEAT, UDP_PROBE and rekeys)");
	require(client.ping(ip), "data over UDP under the renewed keys");
	client.send(net::ApplySetting{ "tunnel.rekey_interval_s", "3600" });
	require(client.set_udp(false), "switch back to TCP");
	require(client.ping(ip), "data over TCP again");
	client.send(net::Stop{ true, ctrl::Code::normal });
	require(nullptr != client.wait_for<net::Stopped>(), "disconnect");
}

} // namespace

int main(int argc, char** argv)
{
	const std::vector<std::string> args(argv + 1, argv + argc);

#ifdef COMPAT_HAS_PEER_INFO
	if (1 == args.size() && "--key-exchange" == args[0])
	{
		std::cout << to_string(ml_kem_available() ? KeyExchange::x25519mlkem768
		                                          : KeyExchange::x25519)
		          << "\n";
		return 0;
	}
#endif
	if (args.empty() || 2 < args.size() || (2 == args.size() && "--refused" != args[1]))
	{
		std::cerr << "usage: compat_client <client.conf> [--refused]\n";
		return 2;
	}
	try
	{
		if (2 == args.size())
		{
			run_refused(args[0]);
		}
		else
		{
			run_session(args[0]);
		}
	}
	catch (const std::exception& error)
	{
		std::cout << "  FAIL  " << error.what() << "\n";
		return 1;
	}
	return 0;
}
