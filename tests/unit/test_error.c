#include "test_main.h"
#include "vpn/error.h"

TEST(every_code_has_a_distinct_name)
{
	int a = 0;
	int b = 0;

	for (a = VPN_EAGAIN; VPN_OK >= a; ++a)
	{
		ASSERT_TRUE(NULL != VPN_StrError(a));
		ASSERT_TRUE(0 < strlen(VPN_StrError(a)));
		ASSERT_TRUE(0 != strcmp("unknown error", VPN_StrError(a)));
		for (b = a + 1; VPN_OK >= b; ++b)
		{
			ASSERT_TRUE(0 != strcmp(VPN_StrError(a), VPN_StrError(b)));
		}
	}
}

TEST(unknown_code)
{
	ASSERT_TRUE(0 == strcmp("unknown error", VPN_StrError(-100)));
	ASSERT_TRUE(0 == strcmp("unknown error", VPN_StrError(7)));
}
