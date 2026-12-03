/**
 * @file test_main.hpp
 * @brief Tiny self-registering test harness (no external framework). It defines main(), so include
 *        it in exactly one .cpp file per test executable.
 *
 * @code
 * #include "test_main.hpp"
 * TEST(adds) { ASSERT_EQ(4, 2 + 2); }
 * @endcode
 *
 * ASSERT_* ends the current test by throwing, so it works in helper functions too. Never use it in
 * a libuv callback or another thread, because no exception may leave those: use EXPECT_* there.
 * SKIP(reason) ends the test without failing it. If every test was skipped, the program exits 77,
 * which CTest reports as skipped.
 */
#ifndef VPN_TEST_MAIN_HPP
#define VPN_TEST_MAIN_HPP

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <exception>
#include <iostream>
#include <span>
#include <sstream>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace vpn::test
{

struct Failure
{
};

struct Skipped
{
};

struct Case
{
	const char* name;
	void (*run)();
};

/** @brief Every registered test, in registration order. */
inline std::vector<Case>& cases()
{
	static std::vector<Case> all;
	return all;
}

/** @brief Set when the running test has failed. Safe to set from any thread. */
inline std::atomic<bool>& failed()
{
	static std::atomic<bool> value{ false };
	return value;
}

struct Registrar
{
	Registrar(const char* name, void (*run)())
	{
		cases().push_back({ name, run });
	}
};

template <class T>
inline constexpr bool IS_PLAIN_INTEGER =
    std::is_integral_v<T> && !std::is_same_v<T, bool> && !std::is_same_v<T, char> &&
    !std::is_same_v<T, wchar_t> && !std::is_same_v<T, char8_t> && !std::is_same_v<T, char16_t> &&
    !std::is_same_v<T, char32_t>;

/** @brief Compares two values; integers of different signedness compare by value. */
template <class A, class B>
bool equal(const A& a, const B& b)
{
	if constexpr (IS_PLAIN_INTEGER<A> && IS_PLAIN_INTEGER<B>)
	{
		return std::cmp_equal(a, b);
	}
	else
	{
		return a == b;
	}
}

/** @brief Text form of a value for failure messages. */
template <class T>
std::string show(const T& value)
{
	std::ostringstream out;

	if constexpr (std::is_enum_v<T>)
	{
		out << static_cast<long long>(value);
	}
	else if constexpr (IS_PLAIN_INTEGER<T>)
	{
		out << +value;
	}
	else if constexpr (requires { out << value; })
	{
		out << value;
	}
	else
	{
		out << "(value)";
	}
	return out.str();
}

/** @brief Compares two byte ranges. */
inline bool bytes_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b)
{
	return std::ranges::equal(a, b);
}

/** @brief Records a failure and prints where it happened. */
inline void report(const char* file, int line, const std::string& what)
{
	std::ostringstream out;

	out << "  " << file << ":" << line << ": " << what << "\n";
	std::cerr << out.str();
	failed() = true;
}

/** @brief Runs every test. @return 0 on success, 1 on failure, 77 when all tests were skipped. */
inline int run_all()
{
	std::size_t failures = 0;
	std::size_t skips = 0;

	for (const Case& test : cases())
	{
		const char* result = " OK ";
		bool skipped = false;

		failed() = false;
		try
		{
			test.run();
		}
		catch (const Skipped&)
		{
			result = "SKIP";
			skipped = true;
		}
		catch (const Failure&)
		{
			failed() = true;
		}
		catch (const std::exception& error)
		{
			report(test.name, 0, std::string("unexpected exception: ") + error.what());
		}
		if (failed())
		{
			result = "FAIL";
			++failures;
		}
		else if (skipped)
		{
			++skips;
		}
		std::cerr << "[" << result << "] " << test.name << "\n";
	}
	std::cerr << cases().size() - failures - skips << "/" << cases().size() << " passed, " << skips
	          << " skipped\n";
	if (0 != failures || cases().empty())
	{
		return 1;
	}
	return (skips == cases().size()) ? 77 : 0;
}

} // namespace vpn::test

#define TEST(name)                                                                        \
	static void test_##name();                                                            \
	static const vpn::test::Registrar test_registrar_##name{ #name, test_##name };        \
	static void test_##name()

#define VPN_TEST_CHECK_(ok, text, on_failure)                                             \
	do                                                                                    \
	{                                                                                     \
		if (!(ok))                                                                        \
		{                                                                                 \
			vpn::test::report(__FILE__, __LINE__, (text));                                \
			on_failure;                                                                   \
		}                                                                                 \
	} while (false)

#define VPN_TEST_EQ_(expected, actual, on_failure)                                        \
	do                                                                                    \
	{                                                                                     \
		const auto& test_e_ = (expected);                                                 \
		const auto& test_a_ = (actual);                                                   \
		VPN_TEST_CHECK_(vpn::test::equal(test_e_, test_a_),                               \
		                std::string(#actual) + ": expected " + vpn::test::show(test_e_) + \
		                    ", got " + vpn::test::show(test_a_),                          \
		                on_failure);                                                      \
	} while (false)

#define ASSERT_TRUE(cond) VPN_TEST_CHECK_(cond, "ASSERT_TRUE(" #cond ")", throw vpn::test::Failure{})
#define ASSERT_EQ(expected, actual) VPN_TEST_EQ_(expected, actual, throw vpn::test::Failure{})
#define ASSERT_BYTES_EQ(expected, actual)                                                 \
	VPN_TEST_CHECK_(vpn::test::bytes_equal((expected), (actual)),                         \
	                "ASSERT_BYTES_EQ(" #expected ", " #actual ")", throw vpn::test::Failure{})

#define EXPECT_TRUE(cond) VPN_TEST_CHECK_(cond, "EXPECT_TRUE(" #cond ")", (void)0)
#define EXPECT_EQ(expected, actual) VPN_TEST_EQ_(expected, actual, (void)0)

#define SKIP(reason)                                                                      \
	do                                                                                    \
	{                                                                                     \
		std::cerr << "  skipped: " << (reason) << "\n";                                   \
		throw vpn::test::Skipped{};                                                       \
	} while (false)

int main()
{
	return vpn::test::run_all();
}

#endif // VPN_TEST_MAIN_HPP
