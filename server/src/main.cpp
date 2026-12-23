/**
 * @file main.cpp
 * @brief `vpn-server` (SRD/docs/10-server-config-and-admin.md §8). Test flags exist only in Debug
 *        builds (SRD/docs/07-test-server.md).
 */
#include "vpn/log.hpp"
#include "vpn/server/server_supervisor.hpp"
#include "vpn/values.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{

using vpn::server::ServerOptions;

int usage()
{
	(void)std::fputs("usage:\n"
	                 "  vpn-server [-c <config>] [-v]\n"
	                 "  vpn-server --cleanup [-c <config>]\n"
	                 "  vpn-server --version\n"
#ifdef VPN_TEST_MODE
	                 "test flags: --no-udp --drop-heartbeats <n> --blackhole <seconds> --no-root "
	                 "--no-tun\n"
#endif
	                 ,
	                 stderr);
	return vpn::server::EXIT_FAILED;
}

/**
 * @brief Parses the command line.
 * @param args The arguments after the program name.
 * @param options Receives the options.
 * @param cleanup Set for `--cleanup`.
 * @return false on a usage error.
 */
bool parse(std::span<const std::string_view> args, ServerOptions& options, bool& cleanup)
{
	cleanup = false;
	for (std::size_t i = 0; args.size() > i; ++i)
	{
		const std::string_view arg = args[i];
		const bool has_value = args.size() > i + 1;

		if ("-c" == arg && has_value)
		{
			options.config_path = std::string(args[++i]);
		}
		else if ("-v" == arg)
		{
			options.verbose = true;
		}
		else if ("--cleanup" == arg)
		{
			cleanup = true;
		}
#ifdef VPN_TEST_MODE
		else if ("--no-udp" == arg)
		{
			options.test.no_udp = true;
		}
		else if ("--no-root" == arg)
		{
			options.test.no_root = true;
		}
		else if ("--no-tun" == arg)
		{
			options.test.no_tun = true;
		}
		else if (("--drop-heartbeats" == arg || "--blackhole" == arg) && has_value)
		{
			const std::optional<std::uint32_t> number = vpn::values::parse_number(
			    args[++i], 0, std::numeric_limits<std::uint32_t>::max() / 1000);

			if (!number)
			{
				return false;
			}
			(("--blackhole" == arg) ? options.test.blackhole_s : options.test.drop_heartbeats) =
			    *number;
		}
#endif
		else
		{
			return false;
		}
	}
	return true;
}

} // namespace

int main(int argc, char** argv)
{
	try
	{
		const std::vector<std::string_view> args(argv + std::min(argc, 1), argv + argc);
		ServerOptions options;
		bool cleanup = false;

		if (1 == args.size() && "--version" == args[0])
		{
			std::cout << "vpn-server " << vpn::software_version() << '\n';
			return 0;
		}
		if (!parse(args, options, cleanup))
		{
			return usage();
		}
		vpn::FileLogger logger;

		if (cleanup)
		{
			return vpn::server::ServerSupervisor::cleanup(options, logger);
		}
		vpn::server::ServerSupervisor supervisor(std::move(options), logger);

		return supervisor.run();
	}
	catch (const std::exception& error)
	{
		(void)std::fprintf(stderr, "vpn-server: %s\n", error.what());
		return vpn::server::EXIT_FAILED;
	}
}
