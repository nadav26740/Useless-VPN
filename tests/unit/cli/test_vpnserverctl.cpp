// Runs the real vpn-server (test mode --no-root --no-tun) and drives it with the real vpnserverctl
// (SRD/docs/10-server-config-and-admin.md §6–§8).
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/unique_fd.hpp"

#include <csignal>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(VPN_TEST_MODE) && defined(VPN_SERVER_PATH) && defined(VPNSERVERCTL_PATH)

using namespace vpn;

extern char** environ; // NOLINT(readability-redundant-declaration): posix_spawn needs it

namespace
{

constexpr int WAIT_MS = 10000;

/** @return A port that the kernel just gave out for that socket type, so it's probably free. */
std::uint16_t free_port(int type)
{
	const UniqueFd fd(::socket(AF_INET, type | SOCK_CLOEXEC, 0));
	sockaddr_in address{};
	socklen_t size = sizeof(address);

	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	EXPECT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	EXPECT_EQ(0, ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size));
	return ntohs(address.sin_port);
}

bool exists(const std::string& path)
{
	struct stat info = {};

	return 0 == ::stat(path.c_str(), &info);
}

/** A server's files, and the server while it runs. */
class Server
{
public:
	Server()
	{
		std::filesystem::create_directories(dir_.file("clients/bundles"));
		crypto::SecretKey seed;

		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		EXPECT_EQ(Err::ok, keyfile::save_seed(dir_.file("host_key"), seed, false));
		std::ofstream(dir_.file("clients/authorized_clients")).flush();
		std::ofstream(config) << "[server]\nlisten = 127.0.0.1\n"
		                      << "tcp_port = " << free_port(SOCK_STREAM) << "\n"
		                      << "udp_port = " << free_port(SOCK_DGRAM) << "\n"
		                      << "public_address = 127.0.0.1\nmax_clients = 4\nworkers = 2\n"
		                      << "[network]\nsubnet = 10.8.0.0/24\nipv6_enabled = true\n"
		                      << "subnet6 = fd00:8::/64\n"
		                      << "[logging]\nlevel = debug\n"
		                      << "[paths]\nhost_key = " << dir_.file("host_key") << "\n"
		                      << "authorized_clients = " << dir_.file("clients/authorized_clients")
		                      << "\nusers_dir = " << dir_.file("clients/bundles") << "\n"
		                      << "admin_socket = " << socket << "\n"
		                      << "state_file = " << dir_.file("server.state") << "\n"
		                      << "[process]\nuser = nobody\n";
	}

	~Server()
	{
		if (0 < pid_)
		{
			(void)::kill(pid_, SIGKILL);
			(void)wait();
		}
	}

	Server(const Server&) = delete;
	Server& operator=(const Server&) = delete;

	/** @brief Starts vpn-server. @return Its pid, or -1. */
	pid_t start(const std::string& log_name = "server.log")
	{
		const std::string log = dir_.file(log_name);
		posix_spawn_file_actions_t actions{};
		std::vector<std::string> args{ VPN_SERVER_PATH, "-c", config, "--no-root", "--no-tun" };
		std::vector<char*> argv;
		pid_t pid = -1;

		for (std::string& arg : args)
		{
			argv.push_back(arg.data());
		}
		argv.push_back(nullptr);
		(void)posix_spawn_file_actions_init(&actions);
		(void)posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, log.c_str(),
		                                       O_WRONLY | O_CREAT | O_TRUNC, 0600);
		const int failed = posix_spawn(&pid, VPN_SERVER_PATH, &actions, nullptr, argv.data(), environ);

		(void)posix_spawn_file_actions_destroy(&actions);
		return (0 == failed) ? pid : -1;
	}

	/** @brief Starts the server that the test owns and waits for its admin socket. */
	bool run()
	{
		pid_ = start();
		for (int waited = 0; 0 < pid_ && WAIT_MS > waited; waited += 10)
		{
			if (exists(socket) && 0 == ctl("status"))
			{
				return true;
			}
			(void)::poll(nullptr, 0, 10);
		}
		return false;
	}

	/** @brief Waits for the owned server to exit. @return Its exit code, or -1. */
	int wait()
	{
		return wait_for(std::exchange(pid_, -1));
	}

	/** @brief Waits for a server to exit, for at most WAIT_MS. @return Its exit code, or -1. */
	static int wait_for(pid_t pid)
	{
		int status = 0;

		for (int waited = 0; 0 < pid && WAIT_MS > waited; waited += 10)
		{
			if (pid == ::waitpid(pid, &status, WNOHANG))
			{
				return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
			}
			(void)::poll(nullptr, 0, 10);
		}
		return -1;
	}

	/** @brief Runs vpnserverctl with this server's socket. @return Its exit code. */
	int ctl(const std::string& args, std::string* out = nullptr) const
	{
		return run_ctl("-s '" + socket + "' " + args, out);
	}

	/** @brief Runs vpnserverctl. @return Its exit code. */
	int run_ctl(const std::string& args, std::string* out = nullptr) const
	{
		const std::string out_path = dir_.file("ctl.out");
		const std::string command =
		    std::string("'" VPNSERVERCTL_PATH "' ") + args + " >'" + out_path + "' 2>/dev/null";
		const int status = std::system(command.c_str());

		if (nullptr != out)
		{
			*out = test::read_text(out_path);
		}
		return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}

	[[nodiscard]] std::string file(std::string_view name) const
	{
		return dir_.file(name);
	}

	[[nodiscard]] pid_t pid() const noexcept
	{
		return pid_;
	}

private:
	const test::TempDir dir_;
	pid_t pid_ = -1;

public:
	const std::string config = dir_.file("server.conf");
	const std::string socket = dir_.file("admin.sock");
};

} // namespace

TEST(every_admin_command_works)
{
	Server server;
	std::string out;

	ASSERT_TRUE(server.run());
	ASSERT_EQ(0, server.ctl("status", &out));
	EXPECT_TRUE(out.starts_with("state=RUNNING sessions=0 max=4 pending=0 uptime_s="));
	EXPECT_TRUE(out.ends_with(" rx_packets=0 tx_packets=0 dropped=0\n"));

	ASSERT_EQ(0, server.ctl("create_user alice", &out));
	const std::string bundle = server.file("clients/bundles/alice.bundle");
	EXPECT_TRUE(out.starts_with("bundle=" + bundle + " fingerprint=SHA256:"));
	EXPECT_TRUE(exists(bundle));
	EXPECT_EQ(1, server.ctl("create_user alice"));
	EXPECT_EQ(1, server.ctl("create_user Bad!"));

	ASSERT_EQ(0, server.ctl("list_users", &out));
	EXPECT_TRUE(out.starts_with("name   fp "));
	EXPECT_TRUE(std::string::npos != out.find("\nalice  SHA256:"));
	EXPECT_TRUE(std::string::npos != out.find("  none    no      none\n"));

	ASSERT_EQ(0, server.ctl("sessions", &out));
	EXPECT_EQ("", out);
	ASSERT_EQ(0, server.ctl("reload", &out));
	EXPECT_EQ("users=1\n", out);
	EXPECT_EQ(1, server.ctl("kick AAAA"));

	ASSERT_EQ(0, server.ctl("delete_user alice"));
	EXPECT_TRUE(!exists(bundle));
	EXPECT_EQ(1, server.ctl("delete_user alice"));

	ASSERT_EQ(0, server.ctl("shutdown"));
	ASSERT_EQ(0, server.wait());
	EXPECT_EQ("", test::read_text(server.file("server.state")));
	EXPECT_TRUE(std::string::npos != test::read_text(server.file("server.log")).find("main info stopped"));
}

TEST(usage_and_connection_errors_exit_2)
{
	const Server server;

	EXPECT_EQ(2, server.run_ctl(""));
	EXPECT_EQ(2, server.run_ctl("bogus"));
	EXPECT_EQ(2, server.run_ctl("kick"));
	EXPECT_EQ(2, server.run_ctl("status extra"));
	EXPECT_EQ(2, server.ctl("status")); // nothing listens
}

TEST(sigterm_stops_the_server)
{
	Server server;

	ASSERT_TRUE(server.run());
	ASSERT_EQ(0, ::kill(server.pid(), SIGTERM));
	ASSERT_EQ(0, server.wait());
	EXPECT_TRUE(std::string::npos !=
	            test::read_text(server.file("server.log")).find("SIGTERM: terminating"));
}

TEST(a_second_server_is_refused_and_cleanup_waits)
{
	Server server;

	ASSERT_TRUE(server.run());
	ASSERT_EQ(1, Server::wait_for(server.start("second.log")));
	EXPECT_TRUE(std::string::npos !=
	            test::read_text(server.file("second.log")).find("another vpn-server is running"));
	const std::string cleanup = std::string("'" VPN_SERVER_PATH "' --cleanup -c '") +
	                            server.config + "' 2>/dev/null";
	const int status = std::system(cleanup.c_str());

	EXPECT_TRUE(WIFEXITED(status) && 1 == WEXITSTATUS(status));
	ASSERT_EQ(0, server.ctl("status")); // the first one still runs
	ASSERT_EQ(0, server.ctl("shutdown"));
	ASSERT_EQ(0, server.wait());
}

#else

TEST(needs_a_debug_build_with_both_tools)
{
	SKIP("vpn-server test flags exist only in Debug builds");
}

#endif
