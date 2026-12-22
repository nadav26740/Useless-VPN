#include "test_main.hpp"
#include "vpn/key_exchange.hpp"

#include <string>

using namespace vpn;

TEST(modes_have_names)
{
	for (const PostQuantum mode : { PostQuantum::optional, PostQuantum::required, PostQuantum::off })
	{
		ASSERT_TRUE(mode == parse_post_quantum(to_string(mode)));
	}
	for (const char* const bad : { "", "on", "Optional", "optional ", "true" })
	{
		ASSERT_TRUE(!parse_post_quantum(bad));
	}
}

TEST(key_exchanges_have_names)
{
	ASSERT_EQ(std::string("x25519"), std::string(to_string(KeyExchange::x25519)));
	ASSERT_EQ(std::string("x25519mlkem768"), std::string(to_string(KeyExchange::x25519mlkem768)));
}

TEST(only_a_missing_ml_kem_is_a_problem)
{
	ASSERT_TRUE(nullptr != post_quantum_problem(PostQuantum::optional, false));
	ASSERT_TRUE(nullptr != post_quantum_problem(PostQuantum::required, false));
	ASSERT_TRUE(nullptr == post_quantum_problem(PostQuantum::off, false));
	ASSERT_TRUE(nullptr == post_quantum_problem(PostQuantum::optional, true));
	ASSERT_TRUE(nullptr == post_quantum_problem(PostQuantum::required, true));
	ASSERT_TRUE(nullptr == post_quantum_problem(PostQuantum::off, true));
}
