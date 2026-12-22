/**
 * @file load_clients.cpp
 * @brief The 100-client test (SRD/docs/08-testing.md §2c, SRD/docs/12-performance.md).
 *
 * Starts the real `vpn-server` in test mode (`--no-root --no-tun`) and runs N clients against it from
 * one thread. The clients speak the protocol themselves with vpn_common's TLS, framing and packet
 * codec, so they need no TUN device and no root. Client i connects from 127.0.0.(2 + i), so the
 * server's per-address limit sees N addresses, as it would see N real clients.
 *
 * Phases: the server's handshake limits (G13), N logins with UDP, `max_clients`, a soak in which
 * every client pings the server's address through its session (EchoTun answers) and rekeys once,
 * then `vpnserverctl shutdown`. It prints a PASS or FAIL line per check, and the measurements.
 *
 * Exit code: 0 when every check passed, 1 otherwise, 2 for a usage error, 77 (skip) in a build
 * without the server's test mode.
 */
#include "test_util.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/crypto.hpp"
#include "vpn/framing.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/keys.hpp"
#include "vpn/packet.hpp"
#include "vpn/protocol.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/tun_config.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <poll.h>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace
{

using namespace vpn;
using Bytes = std::vector<std::uint8_t>;
using Ip4 = TunConfig::Ip4;

constexpr int EXIT_FAILED = 1;
constexpr int EXIT_USAGE = 2;
[[maybe_unused]] constexpr int EXIT_SKIP = 77; // only a build without test mode skips
constexpr std::uint32_t HANDSHAKES_IN_PROGRESS = 16; // [limits] in the generated config
constexpr std::uint32_t HANDSHAKES_PER_IP = 5;
constexpr std::size_t MAX_CLIENTS = 250;
constexpr std::size_t CONCURRENT_LOGINS = 8; // below HANDSHAKES_IN_PROGRESS
constexpr std::uint64_t RETRY_MS = 500;
constexpr std::uint64_t PROBE_RETRY_MS = 500;
constexpr std::uint64_t REFUSAL_WAIT_MS = 500;
constexpr std::size_t IP4_HEADER = 20;
constexpr std::size_t ICMP_ECHO = 8;
constexpr std::uint8_t PROTO_ICMP = 1;
constexpr std::uint8_t ICMP_ECHO_REQUEST = 8;
constexpr std::uint8_t ICMP_ECHO_REPLY = 0;
constexpr std::size_t KEY_ID_AT = proto::UDP_PREFIX_SIZE + 1;
constexpr Ip4 SERVER_TUN_IP{ 10, 8, 0, 1 };

using Clock = std::chrono::steady_clock;

/** Set by SIGINT and SIGTERM. The loops then throw, so the destructors stop the server and delete
 *  its folder. */
volatile std::sig_atomic_t g_interrupted = 0; // NOLINT: written by a signal handler

extern "C" void on_signal(int /*signal*/)
{
	g_interrupted = 1;
}

/** @brief Throws when the tool was interrupted. */
void check_interrupted()
{
	if (0 != g_interrupted)
	{
		throw std::runtime_error("interrupted: the server was stopped and its folder deleted");
	}
}

/** @return Microseconds on a steady clock. */
std::uint64_t now_us()
{
	return static_cast<std::uint64_t>(
	    std::chrono::duration_cast<std::chrono::microseconds>(Clock::now().time_since_epoch())
	        .count());
}

std::uint64_t now_ms()
{
	return now_us() / 1000;
}

/** What the command line asks for. */
struct Options
{
	std::size_t clients = 100;
	std::uint32_t soak_s = 60;
	std::uint32_t workers = 2;
	std::uint32_t pings_per_s = 10;
	std::string server_path;
	std::string ctl_path;
	bool keep = false; /**< Keep the server's folder and log. */
};

/** @return The value of a number option, or nullopt. */
std::optional<std::uint32_t> number(std::string_view text, std::uint32_t low, std::uint32_t high)
{
	std::uint32_t value = 0;
	const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);

	if (std::errc{} != error || text.data() + text.size() != end || low > value || high < value)
	{
		return std::nullopt;
	}
	return value;
}

int usage()
{
	std::cerr << "usage: load_clients [--clients N] [--soak SECONDS] [--workers N] [--pings N]\n"
	             "                    [--server PATH] [--ctl PATH] [--keep]\n"
	             "  --clients  clients to log in, 1-" << MAX_CLIENTS - 1 << " (default 100)\n"
	             "  --soak     seconds of pings after the logins (default 60)\n"
	             "  --workers  server worker threads, 1-16 (default 2)\n"
	             "  --pings    pings per second per client, 1-1000 (default 10)\n"
	             "  --server   vpn-server built with the test mode (default: this build's)\n"
	             "  --ctl      vpnserverctl (default: this build's)\n"
	             "  --keep     keep the server's folder and log\n";
	return EXIT_USAGE;
}

/** @return false on a usage error. */
bool parse(int argc, char** argv, Options& options)
{
	const std::vector<std::string_view> args(argv + std::min(argc, 1), argv + argc);

	for (std::size_t i = 0; args.size() > i; ++i)
	{
		const std::string_view arg = args[i];
		const bool has_value = args.size() > i + 1;
		std::optional<std::uint32_t> value;

		if ("--keep" == arg)
		{
			options.keep = true;
			continue;
		}
		if (!has_value)
		{
			return false;
		}
		const std::string_view text = args[++i];

		if ("--server" == arg)
		{
			options.server_path = text;
		}
		else if ("--ctl" == arg)
		{
			options.ctl_path = text;
		}
		else if ("--clients" == arg && (value = number(text, 1, MAX_CLIENTS - 1)))
		{
			options.clients = *value;
		}
		else if ("--soak" == arg && (value = number(text, 1, 3600)))
		{
			options.soak_s = *value;
		}
		else if ("--workers" == arg && (value = number(text, 1, 16)))
		{
			options.workers = *value;
		}
		else if ("--pings" == arg && (value = number(text, 1, 1000)))
		{
			options.pings_per_s = *value;
		}
		else
		{
			return false;
		}
	}
	return true;
}

// ---- results ----

/** The PASS and FAIL lines. */
class Report
{
public:
	void check(bool ok, const std::string& what)
	{
		std::cout << (ok ? "  PASS  " : "  FAIL  ") << what << std::endl;
		failed_ = failed_ || !ok;
	}

	[[nodiscard]] bool failed() const noexcept
	{
		return failed_;
	}

private:
	bool failed_ = false;
};

/** @return The value at a fraction of the sorted values, e.g. 0.99, or 0 when there are none. */
template <class T>
T percentile(std::vector<T> values, double fraction)
{
	if (values.empty())
	{
		return T{};
	}
	std::ranges::sort(values);
	const auto at = static_cast<std::size_t>(fraction * static_cast<double>(values.size() - 1));

	return values[at];
}

// ---- the server process ----

/** @return A port that the kernel just gave out, so it's probably free. */
std::uint16_t free_port(int type)
{
	const UniqueFd fd(::socket(AF_INET, type | SOCK_CLOEXEC, 0));
	sockaddr_in address{};
	socklen_t size = sizeof(address);

	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (0 != ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) ||
	    0 != ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size))
	{
		return 0;
	}
	return ntohs(address.sin_port);
}

/** Memory and CPU time of a process, from /proc. */
struct Usage
{
	std::uint64_t rss_kib = 0;
	double cpu_s = 0; /**< User and system time. */
};

Usage usage_of(pid_t pid)
{
	Usage usage;
	std::ifstream status("/proc/" + std::to_string(pid) + "/status");

	for (std::string line; std::getline(status, line);)
	{
		if (line.starts_with("VmRSS:"))
		{
			usage.rss_kib = std::strtoull(line.c_str() + 6, nullptr, 10);
		}
	}
	std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
	std::string text((std::istreambuf_iterator<char>(stat)), std::istreambuf_iterator<char>());
	const std::size_t end = text.rfind(')'); // the name may hold spaces

	if (std::string::npos != end)
	{
		std::istringstream fields(text.substr(end + 2));
		std::string field;
		std::uint64_t utime = 0;
		std::uint64_t stime = 0;

		for (int index = 3; fields >> field; ++index) // field 3 is the state
		{
			if (14 == index)
			{
				utime = std::strtoull(field.c_str(), nullptr, 10);
			}
			else if (15 == index)
			{
				stime = std::strtoull(field.c_str(), nullptr, 10);
				break;
			}
		}
		usage.cpu_s = static_cast<double>(utime + stime) / static_cast<double>(::sysconf(_SC_CLK_TCK));
	}
	return usage;
}

/** Marks a folder as this tool's, with the pid of the run that made it. */
constexpr const char* OWNER_FILE = "load_clients.pid";

/**
 * @brief Deletes the folders of earlier runs that were killed (SIGKILL runs no destructor): those
 *        with an OWNER_FILE whose process is gone. Other folders are never touched.
 */
void remove_stale_folders()
{
	std::error_code error;

	for (const auto& entry : std::filesystem::directory_iterator(std::filesystem::temp_directory_path(), error))
	{
		std::ifstream owner(entry.path() / OWNER_FILE);
		pid_t pid = 0;

		if (entry.path().filename().string().starts_with("vpntest-") && owner >> pid && 0 < pid &&
		    0 != ::kill(pid, 0) && ESRCH == errno)
		{
			owner.close();
			std::filesystem::remove_all(entry.path(), error);
			std::cout << "removed " << entry.path().string() << ", left by a run that was killed\n";
		}
	}
}

/** The server's folder, keys and config, and the server while it runs. */
class Server
{
public:
	Server(const Options& options, const std::vector<crypto::PublicKey>& clients)
	    : options_(options), tcp_port_(free_port(SOCK_STREAM)), udp_port_(free_port(SOCK_DGRAM))
	{
		std::filesystem::create_directories(dir_.file("clients/bundles"));
		std::ofstream(dir_.file(OWNER_FILE)) << ::getpid() << "\n";
		if (Err::ok != crypto::random_bytes(seed_.span()) ||
		    Err::ok != crypto::ed25519_public(seed_, key_) ||
		    Err::ok != keyfile::save_seed(dir_.file("host_key"), seed_, false))
		{
			throw std::runtime_error("can't make the host key");
		}
		std::ofstream authorized(dir_.file("clients/authorized_clients"));

		for (std::size_t i = 0; clients.size() > i; ++i)
		{
			authorized << keyfile::public_text(clients[i]) << std::format(" name=load{:03}\n", i);
		}
		std::ofstream(config_) << "[server]\nlisten = 127.0.0.1\n"
		                       << "tcp_port = " << tcp_port_ << "\nudp_port = " << udp_port_ << "\n"
		                       << "public_address = 127.0.0.1\n"
		                       << "max_clients = " << options.clients << "\n"
		                       << "workers = " << options.workers << "\n"
		                       << "[network]\nsubnet = 10.8.0.0/24\nipv6_enabled = false\n"
		                       << "dns_servers =\n"
		                       << "[limits]\nhandshakes_in_progress = " << HANDSHAKES_IN_PROGRESS
		                       << "\nhandshakes_per_ip = " << HANDSHAKES_PER_IP << "\n"
		                       << "[logging]\nlevel = warn\n"
		                       << "[paths]\nhost_key = " << dir_.file("host_key") << "\n"
		                       << "authorized_clients = " << dir_.file("clients/authorized_clients")
		                       << "\nusers_dir = " << dir_.file("clients/bundles") << "\n"
		                       << "admin_socket = " << socket_ << "\n"
		                       << "state_file = " << dir_.file("server.state") << "\n"
		                       << "[process]\nuser = nobody\n";
	}

	~Server()
	{
		if (0 < pid_)
		{
			(void)::kill(pid_, SIGKILL);
			(void)wait_exit(5000);
		}
		if (options_.keep)
		{
			const std::filesystem::path kept = std::filesystem::temp_directory_path() /
			                                   ("load_clients-" + std::to_string(::getpid()));
			std::error_code ignored;

			std::filesystem::create_directories(kept, ignored);
			for (const char* name : { "server.log", "server.conf" })
			{
				std::filesystem::copy_file(dir_.file(name), kept / name, ignored);
			}
			std::cout << "kept the server's log and config in " << kept.string() << "\n";
		}
	}

	Server(const Server&) = delete;
	Server& operator=(const Server&) = delete;

	/** @brief Starts vpn-server and waits for its admin socket. @return false when it didn't start. */
	bool start()
	{
		const std::string log = dir_.file("server.log");
		std::vector<std::string> args{ options_.server_path, "-c", config_, "--no-root", "--no-tun" };
		std::vector<char*> argv;
		const pid_t parent = ::getpid();
		const UniqueFd log_fd(::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));

		for (std::string& arg : args)
		{
			argv.push_back(arg.data());
		}
		argv.push_back(nullptr);
		if (!log_fd)
		{
			return false;
		}
		pid_ = ::fork();
		if (0 == pid_)
		{
			// The server must not outlive this tool, also when ctest kills it on a timeout.
			if (0 != ::prctl(PR_SET_PDEATHSIG, SIGKILL) || parent != ::getppid() ||
			    STDERR_FILENO != ::dup2(log_fd.get(), STDERR_FILENO))
			{
				::_exit(127);
			}
			(void)::execv(argv[0], argv.data());
			::_exit(127);
		}
		if (0 > pid_)
		{
			pid_ = -1;
			return false;
		}
		for (int waited = 0; 10000 > waited; waited += 20)
		{
			struct stat info = {};

			if (0 == ::stat(socket_.c_str(), &info) && 0 == ctl("status"))
			{
				return true;
			}
			(void)::poll(nullptr, 0, 20);
		}
		return false;
	}

	/** @brief Runs vpnserverctl with this server's socket. @return Its exit code. */
	int ctl(const std::string& command, std::string* out = nullptr) const
	{
		const std::string out_path = dir_.file("ctl.out");
		const std::string line = "'" + options_.ctl_path + "' -s '" + socket_ + "' " + command +
		                         " >'" + out_path + "' 2>/dev/null";
		const int status = std::system(line.c_str());

		if (nullptr != out)
		{
			*out = test::read_text(out_path);
		}
		return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}

	/** @return A number field of `vpnserverctl status`, e.g. "sessions", or nullopt. */
	[[nodiscard]] std::optional<std::uint64_t> status_field(std::string_view name) const
	{
		std::string out;

		if (0 != ctl("status", &out))
		{
			return std::nullopt;
		}
		const std::string key = " " + std::string(name) + "=";
		const std::size_t at = out.find(key);

		if (std::string::npos == at)
		{
			return std::nullopt;
		}
		return std::strtoull(out.c_str() + at + key.size(), nullptr, 10);
	}

	/** @brief Waits for the server to exit. @return Its exit code, or -1. */
	int wait_exit(int wait_ms)
	{
		int status = 0;

		for (int waited = 0; 0 < pid_ && wait_ms > waited; waited += 10)
		{
			if (pid_ == ::waitpid(pid_, &status, WNOHANG))
			{
				pid_ = -1;
				return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
			}
			(void)::poll(nullptr, 0, 10);
		}
		return -1;
	}

	[[nodiscard]] pid_t pid() const noexcept
	{
		return pid_;
	}

	[[nodiscard]] const crypto::PublicKey& key() const noexcept
	{
		return key_;
	}

	[[nodiscard]] std::uint16_t tcp_port() const noexcept
	{
		return tcp_port_;
	}

	[[nodiscard]] std::uint16_t udp_port() const noexcept
	{
		return udp_port_;
	}

	[[nodiscard]] std::string log() const
	{
		return dir_.file("server.log");
	}

private:
	const Options& options_;
	const test::TempDir dir_;
	const std::string config_ = dir_.file("server.conf");
	const std::string socket_ = dir_.file("admin.sock");
	crypto::SecretKey seed_;
	crypto::PublicKey key_{};
	std::uint16_t tcp_port_;
	std::uint16_t udp_port_;
	pid_t pid_ = -1;
};

// ---- sockets ----

/** @return A loopback address 127.a.b.c. */
in_addr loopback(std::uint8_t b, std::uint8_t c)
{
	in_addr address{};

	address.s_addr = htonl((127U << 24U) | (std::uint32_t{ b } << 8U) | c);
	return address;
}

/** @return A non-blocking socket bound to `source`, connecting to 127.0.0.1:port. */
UniqueFd connect_from(int type, in_addr source, std::uint16_t port)
{
	UniqueFd fd(::socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	sockaddr_in local{};
	sockaddr_in remote{};

	local.sin_family = AF_INET;
	local.sin_addr = source;
	remote.sin_family = AF_INET;
	remote.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	remote.sin_port = htons(port);
	if (!fd || 0 != ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&local), sizeof(local)) ||
	    (0 != ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) &&
	     EINPROGRESS != errno))
	{
		return {};
	}
	return fd;
}

/** What a connection the server got and then closed looks like from here. */
enum class Seen
{
	open,   /**< Still waiting for something. */
	closed, /**< EOF or reset. */
	data    /**< The server sent bytes. */
};

Seen look(int fd)
{
	std::array<std::uint8_t, 256> bytes{};
	const ssize_t got = ::recv(fd, bytes.data(), bytes.size(), MSG_PEEK);

	if (0 < got)
	{
		return Seen::data;
	}
	return (0 == got || (EAGAIN != errno && EWOULDBLOCK != errno && ENOTCONN != errno)) ? Seen::closed
	                                                                                   : Seen::open;
}

// ---- one client ----

/** @return An ICMP echo request from `source` to the server's tunnel address. */
Bytes echo_request(const Ip4& source, std::uint16_t id, std::uint16_t sequence)
{
	Bytes packet(IP4_HEADER + ICMP_ECHO + 8, 0);

	packet[0] = 0x45;
	packet[3] = static_cast<std::uint8_t>(packet.size());
	packet[8] = 64;
	packet[9] = PROTO_ICMP;
	std::ranges::copy(source, packet.begin() + 12);
	std::ranges::copy(SERVER_TUN_IP, packet.begin() + 16);
	packet[IP4_HEADER] = ICMP_ECHO_REQUEST;
	packet[IP4_HEADER + 4] = static_cast<std::uint8_t>(id >> 8U);
	packet[IP4_HEADER + 5] = static_cast<std::uint8_t>(id & 0xFFU);
	packet[IP4_HEADER + 6] = static_cast<std::uint8_t>(sequence >> 8U);
	packet[IP4_HEADER + 7] = static_cast<std::uint8_t>(sequence & 0xFFU);
	std::uint32_t sum = 0;

	for (std::size_t i = IP4_HEADER; packet.size() > i; i += 2)
	{
		sum += (std::uint32_t{ packet[i] } << 8U) | packet[i + 1];
	}
	while (0 != (sum >> 16U))
	{
		sum = (sum & 0xFFFFU) + (sum >> 16U);
	}
	const auto checksum = static_cast<std::uint16_t>(~sum);

	packet[IP4_HEADER + 2] = static_cast<std::uint8_t>(checksum >> 8U);
	packet[IP4_HEADER + 3] = static_cast<std::uint8_t>(checksum & 0xFFU);
	return packet;
}

/** @return A TCP frame: length, type, content. */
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

/** What every client shares. */
struct Shared
{
	crypto::PublicKey host_key{};
	std::uint16_t tcp_port = 0;
	std::uint16_t udp_port = 0;
	std::uint64_t ping_interval_us = 100000;
};

/** One client: its own key, source address, TLS connection, UDP socket and keys. */
class Client
{
public:
	enum class State
	{
		idle,
		connecting,
		handshake,
		registering, // WELCOME came, UDP_REGISTER sent
		probing,     // UDP_REGISTER_ACK came, UDP_PROBE sent
		running,
		refused, // closed by the server before TLS
		closed,  // closed by the server after login
		failed
	};

	Client(std::size_t index, const crypto::SecretKey& seed, const Shared& shared)
	    : index_(index), shared_(shared), source_(loopback(0, static_cast<std::uint8_t>(2 + index))),
	      context_(TlsContext::create(TlsRole::client, seed))
	{
		if (nullptr == context_)
		{
			throw std::runtime_error("can't make a client TLS context");
		}
	}

	/** @brief Opens the TCP connection. Safe to call again after a refusal. */
	void connect()
	{
		tcp_ = connect_from(SOCK_STREAM, source_, shared_.tcp_port);
		tls_.reset();
		framer_ = std::make_unique<TcpFramer>();
		output_.clear();
		got_server_bytes_ = false;
		hello_sent_ = false;
		state_ = tcp_ ? State::connecting : State::failed;
		if (!tcp_)
		{
			fail("can't open a TCP socket");
			return;
		}
		if (0 == login_started_us_)
		{
			login_started_us_ = now_us();
		}
		++attempts_;
	}

	/** @brief Adds this client's sockets to a poll set. */
	void watch(std::vector<pollfd>& fds, std::vector<Client*>& owners)
	{
		if (tcp_ && (State::refused != state_ && State::closed != state_ && State::failed != state_))
		{
			const short events = static_cast<short>(
			    POLLIN | ((State::connecting == state_ || !output_.empty()) ? POLLOUT : 0));

			fds.push_back({ tcp_.get(), events, 0 });
			owners.push_back(this);
		}
		if (udp_)
		{
			fds.push_back({ udp_.get(), POLLIN, 0 });
			owners.push_back(this);
		}
	}

	/** @brief Handles what poll() saw on one of this client's sockets. */
	void ready(const pollfd& fd)
	{
		if (udp_ && fd.fd == udp_.get())
		{
			read_udp();
			return;
		}
		if (State::connecting == state_ && 0 != (fd.revents & (POLLOUT | POLLERR | POLLHUP)))
		{
			connected();
		}
		if (0 != (fd.revents & (POLLIN | POLLERR | POLLHUP)) && tcp_)
		{
			read_tcp();
		}
		if (0 != (fd.revents & POLLOUT))
		{
			send_output();
		}
	}

	/** @brief Timers: probe retries, pings and the rekey. */
	void tick(std::uint64_t now, bool pinging)
	{
		keys_.expire(now / 1000);
		if (State::probing == state_ && PROBE_RETRY_MS * 1000 <= now - probe_sent_us_)
		{
			send_probe();
		}
		if (State::running != state_)
		{
			return;
		}
		if (pinging && next_ping_us_ <= now)
		{
			next_ping_us_ = now + shared_.ping_interval_us;
			ping(now);
		}
		if (rekey_at_us_ && *rekey_at_us_ <= now && !rekey_secret_)
		{
			start_rekey();
		}
	}

	/** @brief Makes the client rekey at that time. */
	void rekey_at(std::uint64_t at_us)
	{
		rekey_at_us_ = at_us;
	}

	[[nodiscard]] State state() const noexcept
	{
		return state_;
	}

	[[nodiscard]] bool busy_logging_in() const noexcept
	{
		return State::connecting == state_ || State::handshake == state_ ||
		       State::registering == state_ || State::probing == state_;
	}

	[[nodiscard]] std::size_t index() const noexcept
	{
		return index_;
	}

	[[nodiscard]] const Ip4& tun_ip() const noexcept
	{
		return config_.tun_ip;
	}

	[[nodiscard]] std::uint64_t login_us() const noexcept
	{
		return login_us_;
	}

	[[nodiscard]] std::uint32_t attempts() const noexcept
	{
		return attempts_;
	}

	[[nodiscard]] std::uint64_t pings_sent() const noexcept
	{
		return sent_us_.size();
	}

	[[nodiscard]] std::uint64_t pings_answered() const noexcept
	{
		return rtts_us_.size();
	}

	[[nodiscard]] const std::vector<std::uint64_t>& rtts_us() const noexcept
	{
		return rtts_us_;
	}

	[[nodiscard]] bool rekeyed() const noexcept
	{
		return rekey_confirmed_;
	}

	[[nodiscard]] std::optional<ctrl::Code> close_code() const noexcept
	{
		return close_code_;
	}

	[[nodiscard]] const std::string& problem() const noexcept
	{
		return problem_;
	}

private:
	void fail(const std::string& why)
	{
		if (problem_.empty())
		{
			problem_ = why;
		}
		state_ = State::failed;
	}

	void connected()
	{
		int error = 0;
		socklen_t size = sizeof(error);

		if (0 != ::getsockopt(tcp_.get(), SOL_SOCKET, SO_ERROR, &error, &size) || 0 != error)
		{
			state_ = State::refused;
			return;
		}
		tls_ = TlsSession::create(*context_, shared_.host_key);
		if (nullptr == tls_)
		{
			fail("can't make a TLS session");
			return;
		}
		state_ = State::handshake;
		(void)tls_->handshake(); // the ClientHello
		flush();
	}

	void read_tcp()
	{
		std::array<std::uint8_t, 16384> bytes{};
		bool eof = false;

		for (;;)
		{
			const ssize_t got = ::recv(tcp_.get(), bytes.data(), bytes.size(), 0);

			if (0 < got)
			{
				got_server_bytes_ = true;
				if (nullptr != tls_ &&
				    Err::ok != tls_->feed({ bytes.data(), static_cast<std::size_t>(got) }))
				{
					fail("TLS: can't take the server's bytes");
					return;
				}
				continue;
			}
			eof = 0 == got || (EAGAIN != errno && EWOULDBLOCK != errno);
			break;
		}
		if (nullptr != tls_)
		{
			handle_tls();
		}
		if (eof && State::failed != state_)
		{
			end_connection();
		}
	}

	void end_connection()
	{
		tcp_.reset();
		udp_.reset();
		if (!got_server_bytes_ && (State::connecting == state_ || State::handshake == state_))
		{
			state_ = State::refused; // closed before TLS
		}
		else if (State::closed != state_)
		{
			if (!close_code_)
			{
				problem_ = "the connection ended without CLOSE";
			}
			state_ = State::closed;
		}
	}

	void handle_tls()
	{
		if (TlsState::handshake == tls_->state())
		{
			(void)tls_->handshake();
		}
		switch (tls_->state())
		{
		case TlsState::handshake:
			flush();
			return;
		case TlsState::open:
			if (!hello_sent_)
			{
				hello_sent_ = true;
				Hello hello = own_hello("load-test");

				if (Err::ok != add_reserved(hello))
				{
					fail("no randomness for HELLO");
					return;
				}
				send_tcp({ 0, hello });
			}
			break;
		case TlsState::closed:
			end_connection();
			return;
		case TlsState::unknown_host_key:
		case TlsState::host_key_changed:
			fail("TLS: the server's host key isn't the one expected");
			return;
		case TlsState::failed:
			fail(std::string("TLS: ") + tls_->error_text());
			return;
		}
		std::array<std::uint8_t, TlsSession::MAX_RECORD> plain{};
		std::size_t got = 0;

		while (TlsState::open == tls_->state() && Err::ok == tls_->read(plain, got) && 0 < got)
		{
			std::span<std::uint8_t> input(plain.data(), got);
			Frame frame;
			Err framed = Err::ok;

			while (Err::ok == (framed = framer_->next(input, frame)))
			{
				on_frame(frame);
			}
			if (Err::protocol == framed)
			{
				fail("a broken TCP frame");
				return;
			}
		}
		flush();
	}

	void on_frame(const Frame& frame)
	{
		ctrl::Message message;

		if (proto::FRAME_DATA == frame.type)
		{
			return; // the session uses UDP: nothing is expected here
		}
		if (Err::ok != ctrl::decode(frame.content, message, proto::Version::v3))
		{
			fail("an undecodable control message");
			return;
		}
		std::visit([this, &message](const auto& body) { on_message(message.request_id, body); },
		           message.body);
	}

	void on_message(std::uint32_t /*id*/, const Welcome& welcome)
	{
		crypto::SecretKey secret;

		if (State::handshake != state_ || Err::ok != tls_->take_udp_secret(secret) ||
		    Err::ok != keys_.install_initial(secret))
		{
			fail("WELCOME at the wrong time, or no UDP keys");
			return;
		}
		config_ = welcome.tunnel;
		udp_ = connect_from(SOCK_DGRAM, source_, shared_.udp_port);
		if (!udp_)
		{
			fail("can't open the UDP socket");
			return;
		}
		state_ = State::registering;
		send_tcp({ next_request(), ctrl::UdpRegister{} });
	}

	void on_message(std::uint32_t /*id*/, const ctrl::UdpRegisterAck& /*ack*/)
	{
		if (State::registering != state_)
		{
			fail("UDP_REGISTER_ACK at the wrong time");
			return;
		}
		state_ = State::probing;
		send_probe();
	}

	void on_message(std::uint32_t id, const ctrl::RekeyAck& ack)
	{
		crypto::SecretKey shared;

		if (!rekey_secret_ || id != rekey_request_ || rekey_key_id_ != ack.new_key_id ||
		    Err::ok != crypto::x25519_shared(*rekey_secret_, ack.eph_pub, shared) ||
		    Err::ok != keys_.rekey(shared, ack.new_key_id))
		{
			fail("a bad REKEY_ACK");
			return;
		}
		rekey_acked_ = true;
		send_probe(); // the server switches when a packet under the new key arrives
	}

	void on_message(std::uint32_t id, const ctrl::Error& error)
	{
		if (ctrl::Code::rekey_failed == error.code && id == rekey_request_)
		{
			rekey_secret_.reset(); // the previous rekey isn't confirmed yet: try again later
			rekey_at_us_ = now_us() + 1000000;
			return;
		}
		fail(std::string("ERROR ") + ctrl::to_string(error.code));
	}

	void on_message(std::uint32_t /*id*/, const ctrl::Close& close)
	{
		close_code_ = close.reason;
		state_ = State::closed;
	}

	void on_message(std::uint32_t /*id*/, const ctrl::Pong& /*pong*/)
	{
	}

	template <class Other>
	void on_message(std::uint32_t /*id*/, const Other& /*other*/)
	{
		fail("an unexpected control message over TCP");
	}

	void read_udp()
	{
		for (;;)
		{
			PacketBuffer buffer;
			const std::span<std::uint8_t> room = buffer.tailroom();
			const ssize_t got = ::recv(udp_.get(), room.data(), room.size(), 0);
			std::uint32_t session_id = 0;
			PacketKind kind = PacketKind::control;

			if (0 >= got)
			{
				return;
			}
			(void)buffer.append(static_cast<std::size_t>(got));
			const std::uint8_t key_id =
			    (KEY_ID_AT < buffer.data().size()) ? buffer.data()[KEY_ID_AT] : 0;

			if (Err::ok != pull_session_id(buffer, session_id) || config_.session_id != session_id ||
			    Err::ok != codec_.open(buffer, now_ms(), kind))
			{
				++bad_datagrams_;
				continue;
			}
			if (rekey_acked_ && rekey_key_id_ == key_id)
			{
				rekey_confirmed_ = true; // the server sends under the new key
			}
			if (PacketKind::tunnel == kind)
			{
				on_reply(buffer.data());
				continue;
			}
			ctrl::Message message;

			if (Err::ok == ctrl::decode(buffer.data(), message) &&
			    std::holds_alternative<ctrl::UdpProbePong>(message.body) && State::probing == state_)
			{
				state_ = State::running;
				login_us_ = now_us() - login_started_us_;
				next_ping_us_ = now_us();
			}
		}
	}

	void on_reply(std::span<const std::uint8_t> packet)
	{
		const std::uint64_t now = now_us();

		if (IP4_HEADER + ICMP_ECHO > packet.size() || ICMP_ECHO_REPLY != packet[IP4_HEADER])
		{
			return;
		}
		const auto sequence = static_cast<std::size_t>((packet[IP4_HEADER + 6] << 8U) |
		                                               packet[IP4_HEADER + 7]);

		if (sent_us_.size() > sequence && !answered_[sequence])
		{
			answered_[sequence] = true;
			rtts_us_.push_back(now - sent_us_[sequence]);
		}
	}

	void ping(std::uint64_t now)
	{
		if (0xFFFF <= sent_us_.size())
		{
			return;
		}
		const auto sequence = static_cast<std::uint16_t>(sent_us_.size());

		sent_us_.push_back(now);
		answered_.push_back(false);
		send_udp(PacketKind::tunnel, echo_request(config_.tun_ip, static_cast<std::uint16_t>(index_),
		                                          sequence));
	}

	void send_probe()
	{
		Bytes encoded;

		probe_sent_us_ = now_us();
		if (Err::ok == ctrl::encode({ next_request(), ctrl::UdpProbe{ probe_sent_us_ } }, encoded))
		{
			send_udp(PacketKind::control, encoded);
		}
	}

	void start_rekey()
	{
		crypto::PublicKey pub{};

		rekey_secret_.emplace();
		if (Err::ok != tls_->update_keys() || Err::ok != crypto::x25519_keypair(*rekey_secret_, pub))
		{
			fail("can't start a rekey");
			return;
		}
		rekey_key_id_ = static_cast<std::uint8_t>(keys_.key_id() + 1);
		rekey_request_ = next_request();
		send_tcp({ rekey_request_, ctrl::Rekey{ rekey_key_id_, pub } });
		rekey_at_us_.reset();
	}

	void send_udp(PacketKind kind, const Bytes& plain)
	{
		PacketBuffer buffer;
		std::uint8_t* const at = buffer.append(plain.size());

		if (nullptr == at)
		{
			return;
		}
		std::ranges::copy(plain, at);
		if (Err::ok != codec_.seal(buffer, kind) ||
		    Err::ok != push_session_id(buffer, config_.session_id))
		{
			fail("can't seal a UDP packet");
			return;
		}
		(void)::send(udp_.get(), buffer.data().data(), buffer.data().size(), 0);
	}

	void send_tcp(const ctrl::Message& message)
	{
		Bytes encoded;

		if (Err::ok != ctrl::encode(message, encoded) ||
		    Err::ok != tls_->write(frame_of(proto::FRAME_CONTROL, encoded)))
		{
			fail("can't send a control message");
			return;
		}
		flush();
	}

	void flush()
	{
		Bytes more;

		tls_->take_output(more);
		output_.insert(output_.end(), more.begin(), more.end());
		send_output();
	}

	void send_output()
	{
		while (tcp_ && !output_.empty() && State::connecting != state_)
		{
			const ssize_t sent = ::send(tcp_.get(), output_.data(), output_.size(), MSG_NOSIGNAL);

			if (0 >= sent)
			{
				return; // EAGAIN: POLLOUT brings us back; an error shows up as EOF
			}
			output_.erase(output_.begin(), output_.begin() + sent);
		}
	}

	std::uint32_t next_request()
	{
		return ++request_;
	}

	std::size_t index_;
	const Shared& shared_;
	in_addr source_;
	std::unique_ptr<TlsContext> context_;
	std::unique_ptr<TlsSession> tls_;
	std::unique_ptr<TcpFramer> framer_;
	SessionKeys keys_{ Role::client };
	PacketCodec codec_{ keys_ };
	UniqueFd tcp_;
	UniqueFd udp_;
	Bytes output_;
	State state_ = State::idle;
	bool got_server_bytes_ = false;
	bool hello_sent_ = false;
	TunConfig config_;
	std::uint32_t request_ = 0;
	std::uint32_t attempts_ = 0;
	std::uint64_t login_started_us_ = 0;
	std::uint64_t login_us_ = 0;
	std::uint64_t probe_sent_us_ = 0;
	std::uint64_t next_ping_us_ = 0;
	std::vector<std::uint64_t> sent_us_;
	std::vector<bool> answered_;
	std::vector<std::uint64_t> rtts_us_;
	std::uint64_t bad_datagrams_ = 0;
	std::optional<std::uint64_t> rekey_at_us_;
	std::optional<crypto::SecretKey> rekey_secret_;
	std::uint8_t rekey_key_id_ = 0;
	std::uint32_t rekey_request_ = 0;
	bool rekey_acked_ = false;
	bool rekey_confirmed_ = false;
	std::optional<ctrl::Code> close_code_;
	std::string problem_;
};

/** All the clients, and the loop that runs them. */
class Fleet
{
public:
	explicit Fleet(std::vector<std::unique_ptr<Client>>& clients) : clients_(clients)
	{
	}

	/** @brief Runs every client until `done` or the time is up. @return done(). */
	bool run_until(const std::function<bool()>& done, std::uint64_t wait_ms, bool pinging = false,
	               const std::function<void()>& each = {})
	{
		const std::uint64_t end = now_ms() + wait_ms;
		std::vector<pollfd> fds;
		std::vector<Client*> owners;

		while (now_ms() < end)
		{
			check_interrupted();
			if (done())
			{
				return true;
			}
			fds.clear();
			owners.clear();
			for (const std::unique_ptr<Client>& client : clients_)
			{
				client->watch(fds, owners);
			}
			(void)::poll(fds.data(), fds.size(), 1);
			for (std::size_t i = 0; fds.size() > i; ++i)
			{
				if (0 != fds[i].revents)
				{
					owners[i]->ready(fds[i]);
				}
			}
			const std::uint64_t now = now_us();

			for (const std::unique_ptr<Client>& client : clients_)
			{
				client->tick(now, pinging);
			}
			if (each)
			{
				each();
			}
		}
		return done();
	}

	/** @return How many clients are in a state. */
	[[nodiscard]] std::size_t count(Client::State state) const
	{
		return static_cast<std::size_t>(std::ranges::count_if(
		    clients_, [state](const std::unique_ptr<Client>& client) { return state == client->state(); }));
	}

private:
	std::vector<std::unique_ptr<Client>>& clients_;
};

// ---- the phases ----

/**
 * @brief Opens `count` TCP connections that send nothing, from the addresses `source(i)`, and
 *        counts how many the server closed at once.
 * @return The connections, still open where the server kept them.
 */
std::vector<UniqueFd> idle_connections(std::size_t count, const std::function<in_addr(std::size_t)>& source,
                                       std::uint16_t port, std::size_t& refused)
{
	std::vector<UniqueFd> connections;

	for (std::size_t i = 0; count > i; ++i)
	{
		connections.push_back(connect_from(SOCK_STREAM, source(i), port));
		(void)::poll(nullptr, 0, 5); // in order, so the first ones are the ones kept
	}
	(void)::poll(nullptr, 0, static_cast<int>(REFUSAL_WAIT_MS));
	refused = static_cast<std::size_t>(std::ranges::count_if(
	    connections, [](const UniqueFd& fd) { return !fd || Seen::closed == look(fd.get()); }));
	return connections;
}

/** @brief Closes the connections and waits until the server has no handshake in progress. */
bool release(std::vector<UniqueFd>& connections, const Server& server)
{
	connections.clear();
	for (int waited = 0; 5000 > waited; waited += 50)
	{
		if (std::optional<std::uint64_t>{ 0 } == server.status_field("pending"))
		{
			return true;
		}
		(void)::poll(nullptr, 0, 50);
	}
	return false;
}

void check_limits(const Server& server, Report& report)
{
	std::size_t refused = 0;

	// From one address: HANDSHAKES_PER_IP are taken, the next one is closed before TLS.
	std::vector<UniqueFd> same = idle_connections(
	    HANDSHAKES_PER_IP + 1, [](std::size_t) { return loopback(2, 1); }, server.tcp_port(), refused);

	report.check(1 == refused, "per address: " + std::to_string(HANDSHAKES_PER_IP) +
	                               " handshakes from one address are taken, the next is closed "
	                               "before TLS (closed: " + std::to_string(refused) + ")");
	report.check(release(same, server), "the server forgets handshakes that were abandoned");

	// From many addresses: HANDSHAKES_IN_PROGRESS are taken, the rest are closed.
	const std::size_t extra = 4;
	std::vector<UniqueFd> many = idle_connections(
	    HANDSHAKES_IN_PROGRESS + extra,
	    [](std::size_t i) { return loopback(3, static_cast<std::uint8_t>(1 + i)); }, server.tcp_port(),
	    refused);

	report.check(extra == refused, "in progress: " + std::to_string(HANDSHAKES_IN_PROGRESS) +
	                                   " handshakes are taken at once, the rest are closed before "
	                                   "TLS (closed: " + std::to_string(refused) + " of " +
	                                   std::to_string(HANDSHAKES_IN_PROGRESS + extra) + ")");
	report.check(release(many, server), "the server forgets handshakes that were abandoned");
}

/** @brief Logs in every client, CONCURRENT_LOGINS at a time, retrying refusals. */
bool log_in(Fleet& fleet, std::vector<std::unique_ptr<Client>>& clients, std::size_t first,
            std::size_t count, std::uint64_t wait_ms)
{
	std::vector<std::uint64_t> retry_at(clients.size(), 0);
	const auto in_range = [first, count](const std::unique_ptr<Client>& client)
	{ return first <= client->index() && first + count > client->index(); };
	const auto start_more = [&]
	{
		std::size_t busy = static_cast<std::size_t>(std::ranges::count_if(
		    clients, [](const std::unique_ptr<Client>& client) { return client->busy_logging_in(); }));
		const std::uint64_t now = now_ms();

		for (const std::unique_ptr<Client>& client : clients)
		{
			if (CONCURRENT_LOGINS <= busy)
			{
				return;
			}
			if (!in_range(client))
			{
				continue;
			}
			std::uint64_t& at = retry_at[client->index()];

			if (Client::State::refused == client->state() && 0 == at)
			{
				at = now + RETRY_MS; // as a real client backs off
			}
			const bool fresh = Client::State::idle == client->state();
			const bool again = Client::State::refused == client->state() && at <= now;

			if (fresh || again)
			{
				at = 0;
				client->connect();
				++busy;
			}
		}
	};

	return fleet.run_until(
	    [&]
	    {
		    return std::ranges::all_of(clients,
		                               [&](const std::unique_ptr<Client>& client)
		                               {
			                               return !in_range(client) ||
			                                      Client::State::running == client->state() ||
			                                      Client::State::failed == client->state();
		                               });
	    },
	    wait_ms, true, start_more);
}

/**
 * @brief Reads the table that `vpnserverctl sessions` prints: a header line with the field names,
 *        then one line per session.
 * @param listed Set to the number of sessions.
 * @param on_udp Set to the number whose transport is udp.
 */
void count_sessions(const std::string& table, std::size_t& listed, std::size_t& on_udp)
{
	std::istringstream lines(table);
	std::string line;
	std::size_t transport = 0;

	listed = 0;
	on_udp = 0;
	if (!std::getline(lines, line))
	{
		return;
	}
	std::istringstream header(line);
	bool found = false;

	for (std::string name; header >> name && !found; ++transport)
	{
		found = "transport" == name;
	}
	--transport;
	while (std::getline(lines, line))
	{
		std::istringstream cells(line);
		std::string cell;

		++listed;
		for (std::size_t i = 0; i <= transport && cells >> cell; ++i)
		{
			if (found && transport == i && "udp" == cell)
			{
				++on_udp;
			}
		}
	}
}

void print_problems(const std::vector<std::unique_ptr<Client>>& clients, std::size_t count)
{
	std::size_t shown = 0;

	for (std::size_t i = 0; count > i && 5 > shown; ++i)
	{
		if (!clients[i]->problem().empty())
		{
			std::cout << "        client " << i << ": " << clients[i]->problem() << "\n";
			++shown;
		}
	}
}

int run(const Options& options)
{
	Report report;
	const std::size_t n = options.clients;
	std::vector<crypto::SecretKey> seeds(n + 1); // one more for the max_clients check
	std::vector<crypto::PublicKey> keys(n + 1);

	for (std::size_t i = 0; n + 1 > i; ++i)
	{
		if (Err::ok != crypto::random_bytes(seeds[i].span()) ||
		    Err::ok != crypto::ed25519_public(seeds[i], keys[i]))
		{
			std::cerr << "load_clients: can't make the client keys\n";
			return EXIT_FAILED;
		}
	}
	remove_stale_folders();
	Server server(options, keys);

	std::cout << "load_clients: " << n << " clients, " << options.workers << " workers, "
	          << options.pings_per_s << " pings/s per client, " << options.soak_s << " s soak\n";
	if (!server.start())
	{
		std::cerr << "load_clients: vpn-server didn't start, see " << server.log() << "\n";
		return EXIT_FAILED;
	}
	const Usage idle = usage_of(server.pid());

	// 1. The handshake limits (G13).
	check_limits(server, report);

	// 2. Every client logs in and switches to UDP.
	Shared shared;

	shared.host_key = server.key();
	shared.tcp_port = server.tcp_port();
	shared.udp_port = server.udp_port();
	shared.ping_interval_us = 1000000 / options.pings_per_s;
	std::vector<std::unique_ptr<Client>> clients;

	for (std::size_t i = 0; n + 1 > i; ++i)
	{
		clients.push_back(std::make_unique<Client>(i, seeds[i], shared));
	}
	Fleet fleet(clients);
	const std::uint64_t login_start = now_us();
	const bool all_in = log_in(fleet, clients, 0, n, 60000 + 500 * n);
	const double login_s = static_cast<double>(now_us() - login_start) / 1e6;

	report.check(all_in && n == fleet.count(Client::State::running),
	             std::to_string(fleet.count(Client::State::running)) + " of " + std::to_string(n) +
	                 " clients logged in and use UDP");
	print_problems(clients, n);
	std::set<Ip4> addresses;

	for (std::size_t i = 0; n > i; ++i)
	{
		addresses.insert(clients[i]->tun_ip());
	}
	report.check(n == addresses.size(), "every client has its own tunnel address");
	std::string table;
	const bool ctl_ok = 0 == server.ctl("sessions", &table);
	std::size_t listed = 0;
	std::size_t on_udp = 0;

	count_sessions(table, listed, on_udp);
	report.check(ctl_ok && n == listed && n == on_udp, "vpnserverctl sessions lists " + std::to_string(listed) +
	                                             " sessions, " + std::to_string(on_udp) + " on UDP");
	const Usage loaded = usage_of(server.pid());

	// 3. max_clients: one more client is closed before TLS.
	clients[n]->connect();
	(void)fleet.run_until(
	    [&] { return Client::State::refused == clients[n]->state() || !clients[n]->problem().empty(); },
	    3000, true);
	report.check(Client::State::refused == clients[n]->state(),
	             "max_clients = " + std::to_string(n) + ": client " + std::to_string(n + 1) +
	                 " is closed before TLS");

	// 4. Soak: pings from every client, and one rekey each, spread over the middle half.
	const std::uint64_t soak_start = now_us();
	const std::uint64_t soak_us = std::uint64_t{ options.soak_s } * 1000000;

	for (std::size_t i = 0; n > i; ++i)
	{
		clients[i]->rekey_at(soak_start + soak_us / 4 + soak_us / 2 * i / n);
	}
	const Usage before_soak = usage_of(server.pid());

	(void)fleet.run_until([] { return false; }, soak_us / 1000, true);
	const Usage after_soak = usage_of(server.pid());

	(void)fleet.run_until([] { return false; }, 1000, false); // the last replies
	std::uint64_t sent = 0;
	std::uint64_t answered = 0;
	std::vector<std::uint64_t> rtts;
	std::size_t rekeyed = 0;

	for (std::size_t i = 0; n > i; ++i)
	{
		sent += clients[i]->pings_sent();
		answered += clients[i]->pings_answered();
		rtts.insert(rtts.end(), clients[i]->rtts_us().begin(), clients[i]->rtts_us().end());
		rekeyed += clients[i]->rekeyed() ? 1U : 0U;
	}
	report.check(n == fleet.count(Client::State::running),
	             "no session was lost during the soak (" +
	                 std::to_string(fleet.count(Client::State::running)) + " still running)");
	print_problems(clients, n);
	report.check(0 < sent && sent == answered,
	             "every ping was answered (" + std::to_string(answered) + " of " +
	                 std::to_string(sent) + ")");
	report.check(n == rekeyed, std::to_string(rekeyed) + " of " + std::to_string(n) +
	                               " clients rekeyed, and the server switched to the new key");

	// 5. Shutdown: every client gets CLOSE SHUTDOWN, the server exits with 0.
	(void)server.ctl("shutdown");
	(void)fleet.run_until([&] { return n == fleet.count(Client::State::closed); }, 10000);
	const auto shut = static_cast<std::size_t>(std::ranges::count_if(
	    clients, [](const std::unique_ptr<Client>& client)
	    { return ctrl::Code::shutdown == client->close_code(); }));
	const int exit_code = server.wait_exit(10000);

	report.check(n == shut, std::to_string(shut) + " of " + std::to_string(n) +
	                            " clients got CLOSE SHUTDOWN");
	report.check(0 == exit_code, "vpn-server exited with 0 (" + std::to_string(exit_code) + ")");

	// Measurements.
	std::vector<std::uint64_t> logins;
	std::uint64_t attempts = 0;

	for (std::size_t i = 0; n > i; ++i)
	{
		logins.push_back(clients[i]->login_us());
		attempts += clients[i]->attempts();
	}
	const double soak_cpu = after_soak.cpu_s - before_soak.cpu_s;
	const double packets = 2.0 * static_cast<double>(answered); // a request and its reply
	const auto ms = [](std::uint64_t us) { return static_cast<double>(us) / 1000.0; };

	std::printf("measurements:\n");
	std::printf("  logins:  %zu in %.2f s, %llu attempts (%llu refused and retried)\n", n, login_s,
	            static_cast<unsigned long long>(attempts),
	            static_cast<unsigned long long>(attempts - n));
	std::printf("  login time (TCP connect to UDP_PROBE_PONG): p50 %.1f ms, p99 %.1f ms, max %.1f ms\n",
	            ms(percentile(logins, 0.5)), ms(percentile(logins, 0.99)),
	            ms(percentile(logins, 1.0)));
	std::printf("  ping RTT: p50 %.3f ms, p99 %.3f ms, max %.3f ms (%llu pings)\n",
	            ms(percentile(rtts, 0.5)), ms(percentile(rtts, 0.99)), ms(percentile(rtts, 1.0)),
	            static_cast<unsigned long long>(sent));
	std::printf("  server memory: %.1f MiB idle, %.1f MiB with %zu sessions, %.1f KiB per session\n",
	            static_cast<double>(idle.rss_kib) / 1024.0, static_cast<double>(loaded.rss_kib) / 1024.0,
	            n,
	            (loaded.rss_kib > idle.rss_kib)
	                ? static_cast<double>(loaded.rss_kib - idle.rss_kib) / static_cast<double>(n)
	                : 0.0);
	std::printf("  server CPU in the soak: %.1f%% of one core, %.2f us per packet (%.0f packets/s)\n",
	            100.0 * soak_cpu / options.soak_s,
	            (0 < packets) ? 1e6 * soak_cpu / packets : 0.0, packets / options.soak_s);
	std::cout << (report.failed() ? "FAILED" : "passed") << std::endl;
	if (report.failed())
	{
		std::cout << "server log: " << server.log() << " (use --keep to keep it)\n";
	}
	return report.failed() ? EXIT_FAILED : 0;
}

} // namespace

int main(int argc, char** argv)
{
	Options options;

#if defined(VPN_SERVER_PATH) && defined(VPNSERVERCTL_PATH)
	options.server_path = VPN_SERVER_PATH;
	options.ctl_path = VPNSERVERCTL_PATH;
#endif
	if (!parse(argc, argv, options))
	{
		return usage();
	}
#if !defined(VPN_TEST_MODE) && defined(VPN_SERVER_PATH)
	if (VPN_SERVER_PATH == options.server_path)
	{
		std::cout << "load_clients: skipped, this build's vpn-server has no test mode (Debug only)\n";
		return EXIT_SKIP;
	}
#endif
	if (options.server_path.empty() || options.ctl_path.empty())
	{
		return usage();
	}
	(void)std::signal(SIGINT, on_signal);
	(void)std::signal(SIGTERM, on_signal);
	try
	{
		return run(options);
	}
	catch (const std::exception& error)
	{
		std::cerr << "load_clients: " << error.what() << "\n";
		return EXIT_FAILED;
	}
}
