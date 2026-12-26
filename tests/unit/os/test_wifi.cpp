#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/os/wifi.hpp"
#include "vpn/unique_fd.hpp"

#include <filesystem>
#include <netinet/in.h>
#include <sys/socket.h>

using namespace vpn;

TEST(wifi_is_recognised_by_what_the_kernel_lists)
{
	const test::TempDir dir;
	const std::string root = dir.file("net");

	std::filesystem::create_directories(root + "/new/phy80211");
	std::filesystem::create_directories(root + "/old/wireless");
	std::filesystem::create_directories(root + "/wired");
	ASSERT_TRUE(os::is_wifi("new", root));
	ASSERT_TRUE(os::is_wifi("old", root));
	ASSERT_TRUE(!os::is_wifi("wired", root));
	ASSERT_TRUE(!os::is_wifi("missing", root));
	ASSERT_TRUE(!os::is_wifi("", root));
	ASSERT_TRUE(!os::is_wifi("new", root + "/nowhere")); // no /sys
	ASSERT_TRUE(!os::is_wifi("lo"));
}

TEST(the_interface_of_a_connected_socket_is_found)
{
	const UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	sockaddr_in address{};

	ASSERT_EQ(std::string(), os::interface_of(-1));
	ASSERT_EQ(std::string(), os::interface_of(fd.get())); // not connected: 0.0.0.0
	address.sin_family = AF_INET;
	address.sin_port = htons(9);
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ASSERT_EQ(0, ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	ASSERT_EQ(std::string("lo"), os::interface_of(fd.get()));
}
