/**
 * @file main.cpp
 * @brief `vpn-client [-c <config>] [-v]` or `--version` (SRD/docs/04-config-and-control.md §6).
 */
#include "vpn/client/supervisor.hpp"
#include "vpn/log.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <cstdio>
#include <exception>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{

using vpn::client::ClientOptions;

int usage()
{
	(void)std::fputs("usage: vpn-client [-c <config>] [-v]\n"
	                 "       vpn-client --version\n", stderr);
	return vpn::client::EXIT_FAILED;
}

/**
 * @brief Parses the command line.
 * @param args The arguments after the program name.
 * @param options Receives the options.
 * @return false on a usage error.
 */
bool parse(std::span<const std::string_view> args, ClientOptions& options)
{
	for (std::size_t i = 0; args.size() > i; ++i)
	{
		const std::string_view arg = args[i];

		if ("-c" == arg && args.size() > i + 1)
		{
			options.config_path = std::string(args[++i]);
		}
		else if ("-v" == arg)
		{
			options.verbose = true;
		}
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
		ClientOptions options;

		if (1 == args.size() && "--version" == args[0])
		{
			std::cout << "vpn-client " << vpn::software_version() << '\n';
			return 0;
		}
		if (!parse(args, options))
		{
			return usage();
		}
		vpn::FileLogger logger;
		const vpn::client::ClientPlatform platform;
		vpn::client::Supervisor supervisor(std::move(options), platform, logger);

		return supervisor.run();
	}
	catch (const std::exception& error)
	{
		(void)std::fprintf(stderr, "vpn-client: %s\n", error.what());
		return vpn::client::EXIT_FAILED;
	}
}
