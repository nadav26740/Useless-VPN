#include "test_main.hpp"
#include "vpn/values.hpp"

using namespace vpn;

TEST(numbers)
{
	ASSERT_EQ(443U, values::parse_number("443", 1, 65535).value_or(0));
	ASSERT_EQ(1U, values::parse_number("1", 1, 5).value_or(0));
	ASSERT_EQ(5U, values::parse_number("5", 1, 5).value_or(0));
	for (const char* bad : { "", "0", "6", "-1", "+1", " 1", "1 ", "1x", "0x1", "99999999999" })
	{
		ASSERT_TRUE(!values::parse_number(bad, 1, 5));
	}
}

TEST(addresses)
{
	const auto ip = values::parse_ip4("203.0.113.10");

	ASSERT_TRUE((TunConfig::Ip4{ 203, 0, 113, 10 } == ip));
	ASSERT_EQ(std::string("203.0.113.10"), values::to_text(*ip));
	for (const char* bad : { "", "1.2.3", "1.2.3.256", "1.2.3.4 ", "::1", "example.com" })
	{
		ASSERT_TRUE(!values::parse_ip4(bad));
	}
}

TEST(address_lists)
{
	ASSERT_EQ(0U, values::parse_ip4_list("", 3)->size());
	ASSERT_EQ(0U, values::parse_ip4_list("  ", 3)->size());
	ASSERT_EQ(1U, values::parse_ip4_list("1.1.1.1", 3)->size());

	const auto two = values::parse_ip4_list("1.1.1.1 ,  9.9.9.9", 3);

	ASSERT_EQ(2U, two->size());
	ASSERT_TRUE((TunConfig::Ip4{ 9, 9, 9, 9 } == (*two)[1]));
	for (const char* bad : { ",", "1.1.1.1,", "1.1.1.1 9.9.9.9", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4" })
	{
		ASSERT_TRUE(!values::parse_ip4_list(bad, 3));
	}
}
