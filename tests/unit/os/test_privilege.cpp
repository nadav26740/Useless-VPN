#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/os/privilege.hpp"

#include <unistd.h>

using namespace vpn;

TEST(unknown_user)
{
	std::string error;

	ASSERT_EQ(Err::invalid, os::drop_privileges("no-such-user", error));
	ASSERT_EQ(std::string("no such user: no-such-user"), error);
}

TEST(drop_needs_root)
{
	std::string error;

	if (os::has_net_admin())
	{
		SKIP("would really drop privileges");
	}
	ASSERT_EQ(Err::io, os::drop_privileges("root", error));
	ASSERT_EQ(std::string("can't drop privileges: change user: Operation not permitted"), error);
}

TEST(net_admin_matches_the_kernels_report)
{
	constexpr unsigned long long NET_ADMIN = 1ULL << 12;
	const std::string status = test::read_text("/proc/self/status");
	const std::size_t start = status.find("CapEff:\t");

	ASSERT_TRUE(std::string::npos != start);
	const unsigned long long effective = std::stoull(status.substr(start + 8, 16), nullptr, 16);
	ASSERT_EQ(0 == ::geteuid() || 0 != (effective & NET_ADMIN), os::has_net_admin());
}
