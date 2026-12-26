// `--version` of the four programs. It needs no root, no config and no running client or server.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/version.hpp"

#include <string>
#include <sys/wait.h>

using namespace vpn;

/** Runs a program, stores its stdout and returns its exit code. */
static int run(const std::string& program, const std::string& args, std::string& out)
{
	const test::TempDir dir;
	const std::string path = dir.file("stdout");
	const std::string command = "'" + program + "' " + args + " >'" + path + "' 2>/dev/null";
	const int status = std::system(command.c_str());

	out = test::read_text(path);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/** Checks `--version`, and that it is refused together with a config or a command. */
static void check(const std::string& program, const std::string& name, const std::string& extra,
                  int usage_exit)
{
	std::string out;

	EXPECT_EQ(0, run(program, "--version", out));
	EXPECT_EQ(name + " " + std::string(software_version()) + "\n", out);
	EXPECT_EQ(usage_exit, run(program, "--version " + extra, out));
	EXPECT_EQ(std::string(), out);
}

TEST(every_program_prints_its_version)
{
	check(VPNCTL_PATH, "vpnctl", "status", 2);
	check(VPNSERVERCTL_PATH, "vpnserverctl", "status", 2);
	check(VPN_CLIENT_PATH, "vpn-client", "-v", 1);
	check(VPN_SERVER_PATH, "vpn-server", "-v", 1);
}

TEST(vpnctl_prints_its_version_as_json)
{
	const std::string expected = R"({"version":")" + std::string(software_version()) + "\"}\n";
	std::string out;

	EXPECT_EQ(0, run(VPNCTL_PATH, "--format=json --version", out));
	EXPECT_EQ(expected, out);
	EXPECT_EQ(0, run(VPNCTL_PATH, "--version --format=json", out));
	EXPECT_EQ(expected, out);
	EXPECT_EQ(2, run(VPNCTL_PATH, "--version --version", out));
	EXPECT_EQ(2, run(VPNCTL_PATH, "-s /tmp/x.sock --version", out));
}
