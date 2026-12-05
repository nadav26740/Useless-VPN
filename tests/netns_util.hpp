/**
 * @file netns_util.hpp
 * @brief Runs root tests in a child process with its own empty network namespace, so nothing they
 *        do can touch the machine's real network.
 */
#ifndef VPN_TESTS_NETNS_UTIL_HPP
#define VPN_TESTS_NETNS_UTIL_HPP

#include "test_main.hpp"
#include "vpn/error.hpp"
#include "vpn/os/netlink.hpp"

#include <sched.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace vpn::test
{

/** @brief Identifies the network namespace of this process. */
inline ino_t network_namespace()
{
	struct stat info = {};

	return (0 == ::stat("/proc/self/ns/net", &info)) ? info.st_ino : 0;
}

/** @brief Fails the test with the function's own message unless it succeeded. */
inline void ok(Err err, const std::string& error)
{
	if (Err::ok != err)
	{
		report(__FILE__, __LINE__, error);
		throw Failure{};
	}
}

/**
 * @brief Runs a test body in a child process that has its own network namespace, with lo up.
 *        Skips the test without root, or when the namespace can't be made.
 */
inline void in_private_network(void (*body)())
{
	constexpr int NO_NAMESPACE = 77;
	const ino_t real = network_namespace();
	int status = 0;

	if (0 != ::geteuid())
	{
		SKIP("needs root");
	}
	const pid_t child = ::fork();
	ASSERT_TRUE(0 <= child);
	if (0 == child)
	{
		if (0 != ::unshare(CLONE_NEWNET) || 0 == real || real == network_namespace())
		{
			::_exit(NO_NAMESPACE);
		}
		try
		{
			std::string error;
			ok(os::netlink::set_link_up("lo", 65536, error), error);
			body();
		}
		catch (const Failure&)
		{
			failed() = true;
		}
		catch (...)
		{
			report(__FILE__, __LINE__, "unexpected exception");
		}
		::_exit(failed() ? 1 : 0);
	}
	ASSERT_EQ(child, ::waitpid(child, &status, 0));
	if (WIFEXITED(status) && NO_NAMESPACE == WEXITSTATUS(status))
	{
		SKIP("can't create a network namespace");
	}
	ASSERT_EQ(0, status);
}

} // namespace vpn::test

#endif // VPN_TESTS_NETNS_UTIL_HPP
