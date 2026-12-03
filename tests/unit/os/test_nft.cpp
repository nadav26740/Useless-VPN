#include "test_main.hpp"
#include "vpn/os/nft.hpp"
#include "vpn/os/privilege.hpp"

using namespace vpn;
using namespace vpn::os;

TEST(finds_forward_chains_that_drop)
{
	const std::string listing = "table ip filter {\n"
	                            "\tchain INPUT {\n"
	                            "\t\ttype filter hook input priority filter; policy drop;\n"
	                            "\t}\n"
	                            "\tchain FORWARD {\n"
	                            "\t\ttype filter hook forward priority filter; policy drop;\n"
	                            "\t}\n"
	                            "\tchain DOCKER {\n"
	                            "\t}\n"
	                            "}\n"
	                            "table inet open {\n"
	                            "\tchain forward {\n"
	                            "\t\ttype filter hook forward priority filter; policy accept;\n"
	                            "\t}\n"
	                            "}\n"
	                            "table inet own {\n"
	                            "\tchain forward {\n"
	                            "\t\ttype filter hook forward priority filter; policy drop;\n"
	                            "\t}\n"
	                            "}\n"
	                            "table ip6 own {\n"
	                            "\tchain other {\n"
	                            "\t\ttype filter hook forward priority filter + 10; policy drop;\n"
	                            "\t}\n"
	                            "}\n"
	                            "table bridge lan {\n"
	                            "\tchain forward {\n"
	                            "\t\ttype filter hook forward priority filter; policy drop;\n"
	                            "\t}\n"
	                            "}\n";
	const std::vector<std::string> found = nft::parse_forward_drops(listing, "own");

	ASSERT_EQ(2, found.size());
	ASSERT_EQ(std::string("ip filter FORWARD"), found[0]);
	ASSERT_EQ(std::string("ip6 own other"), found[1]);
	ASSERT_TRUE(nft::parse_forward_drops("", "own").empty());
}

TEST(syntax_errors_are_reported)
{
	std::string error;

	ASSERT_EQ(Err::io, nft::run("add nonsense\n", error));
	ASSERT_TRUE(std::string::npos != error.find("syntax error"));
}

TEST(needs_privileges)
{
	std::vector<std::string> chains;
	std::string error;

	if (has_net_admin())
	{
		SKIP("would read the real firewall");
	}
	ASSERT_EQ(Err::io, nft::find_forward_drops("own", chains, error));
	ASSERT_TRUE(!error.empty());
	error.clear();
	ASSERT_EQ(Err::io, nft::delete_table("vpntest", error));
	ASSERT_TRUE(!error.empty());
}
