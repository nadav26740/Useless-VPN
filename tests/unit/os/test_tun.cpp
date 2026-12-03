#include "test_main.hpp"
#include "vpn/os/privilege.hpp"
#include "vpn/os/tun.hpp"

using namespace vpn;

TEST(name_too_long)
{
	std::string error;

	ASSERT_TRUE(!os::open_tun({ .name = "sixteen-letters-" }, error).has_value());
	ASSERT_EQ(std::string("interface name too long: sixteen-letters-"), error);
}

TEST(needs_privileges)
{
	std::string error;

	if (os::has_net_admin())
	{
		SKIP("would create a real device");
	}
	ASSERT_TRUE(!os::open_tun({ .name = "vpntest0" }, error).has_value());
	ASSERT_TRUE(error.starts_with("can't open "));
}
