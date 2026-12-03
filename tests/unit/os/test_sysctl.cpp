#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/os/sysctl.hpp"

using namespace vpn;

TEST(reads_and_writes)
{
	const test::TempDir dir;
	const os::Sysctl sysctl(dir.file(""));
	std::string value;
	std::string error;

	std::filesystem::create_directories(dir.file("net/ipv4"));
	test::write_text(dir.file("net/ipv4/ip_forward"), "12345\n");
	ASSERT_EQ(Err::ok, sysctl.read("net/ipv4/ip_forward", value, error));
	ASSERT_EQ(std::string("12345"), value);
	ASSERT_EQ(Err::ok, sysctl.write("net/ipv4/ip_forward", "1", error));
	ASSERT_EQ(std::string("1\n"), test::read_text(dir.file("net/ipv4/ip_forward")));
	ASSERT_EQ(std::string(), error);
}

TEST(missing_setting)
{
	const test::TempDir dir;
	const os::Sysctl sysctl(dir.file(""));
	std::string value = "unchanged";
	std::string error;

	ASSERT_EQ(Err::io, sysctl.read("missing", value, error));
	ASSERT_EQ(std::string("unchanged"), value);
	ASSERT_TRUE(error.starts_with("can't read "));
	ASSERT_EQ(Err::io, sysctl.write("missing", "1", error));
	ASSERT_TRUE(error.ends_with("/missing: No such file or directory"));
	ASSERT_TRUE(!std::filesystem::exists(dir.file("missing")));
}

TEST(reads_the_real_kernel)
{
	std::string value;
	std::string error;

	ASSERT_EQ(Err::ok, os::Sysctl().read("kernel/ostype", value, error));
	ASSERT_EQ(std::string("Linux"), value);
}
