/**
 * @file test_main.h
 * @brief Tiny self-registering unit-test harness (no external framework).
 *
 * Usage, in exactly one .c file per test executable:
 * @code
 * #include "test_main.h"
 * TEST(adds) { ASSERT_EQ_INT(4, 2 + 2); }
 * @endcode
 * Each TEST registers itself before main() runs. main() runs every test in registration
 * order and returns 1 if any assertion failed. A failed assertion ends only its own test.
 */
#ifndef VPN_TEST_MAIN_H
#define VPN_TEST_MAIN_H

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define TEST_MAX_CASES 256

typedef void (*test_fn_t)(int* failed);

typedef struct
{
	const char* name;
	test_fn_t fn;
} test_case_t;

static test_case_t g_test_cases[TEST_MAX_CASES];
static int g_test_count = 0;

/** @brief Adds a test case to the registry (called from constructors). */
static void TEST_Register(const char* name, test_fn_t fn)
{
	if (TEST_MAX_CASES > g_test_count)
	{
		g_test_cases[g_test_count].name = name;
		g_test_cases[g_test_count].fn = fn;
		++g_test_count;
	}
}

#define TEST(name)                                                                  \
	static void test_##name(int* test_failed_);                                     \
	static void test_register_##name(void) __attribute__((constructor));            \
	static void test_register_##name(void)                                          \
	{                                                                               \
		TEST_Register(#name, test_##name);                                          \
	}                                                                               \
	static void test_##name(int* test_failed_)

#define TEST_FAIL_(...)                                                             \
	do                                                                              \
	{                                                                               \
		fprintf(stderr, "  %s:%d: ", __FILE__, __LINE__);                           \
		fprintf(stderr, __VA_ARGS__);                                               \
		fprintf(stderr, "\n");                                                      \
		*test_failed_ = 1;                                                          \
		return;                                                                     \
	} while (0)

#define ASSERT_TRUE(cond)                                                           \
	do                                                                              \
	{                                                                               \
		if (!(cond))                                                                \
		{                                                                           \
			TEST_FAIL_("ASSERT_TRUE(%s) failed", #cond);                            \
		}                                                                           \
	} while (0)

#define ASSERT_EQ_INT(expected, actual)                                             \
	do                                                                              \
	{                                                                               \
		long long e_ = (long long)(expected);                                       \
		long long a_ = (long long)(actual);                                         \
		if (e_ != a_)                                                               \
		{                                                                           \
			TEST_FAIL_("ASSERT_EQ_INT(%s, %s): expected %lld, got %lld",            \
			           #expected, #actual, e_, a_);                                 \
		}                                                                           \
	} while (0)

#define ASSERT_MEM_EQ(expected, actual, len)                                        \
	do                                                                              \
	{                                                                               \
		if (0 != memcmp((expected), (actual), (len)))                               \
		{                                                                           \
			TEST_FAIL_("ASSERT_MEM_EQ(%s, %s, %s): bytes differ",                   \
			           #expected, #actual, #len);                                   \
		}                                                                           \
	} while (0)

int main(void)
{
	int failures = 0;
	int i = 0;

	for (i = 0; g_test_count > i; ++i)
	{
		int failed = 0;

		g_test_cases[i].fn(&failed);
		fprintf(stderr, "[%s] %s\n", failed ? "FAIL" : " OK ", g_test_cases[i].name);
		failures += failed;
	}
	fprintf(stderr, "%d/%d passed\n", g_test_count - failures, g_test_count);
	return (0 == failures && 0 < g_test_count) ? 0 : 1;
}

#endif /* VPN_TEST_MAIN_H */
