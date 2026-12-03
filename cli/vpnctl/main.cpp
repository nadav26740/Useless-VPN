#include "commands.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <exception>
#include <iostream>
#include <vector>

namespace vpnctl
{

namespace
{

struct Command
{
	std::string_view name;
	int (*run)(Args args); /**< nullptr until the command is implemented. */
	bool uses_socket;
};

constexpr std::array COMMANDS{
	Command{ "status", nullptr, true },      Command{ "get", nullptr, true },
	Command{ "set", nullptr, true },         Command{ "disconnect", nullptr, true },
	Command{ "fingerprint", nullptr, true }, Command{ "watch", nullptr, true },
	Command{ "keygen", keygen, false },      Command{ "import", import_bundle, false },
};

/** @brief Finds and runs the command. */
int run(Args args)
{
	const bool has_socket = 2 <= args.size() && "-s" == args[0];

	if (has_socket)
	{
		args = args.subspan(2);
	}
	if (args.empty())
	{
		return usage();
	}
	const auto* const command = std::ranges::find(COMMANDS, args[0], &Command::name);
	if (COMMANDS.end() == command || (has_socket && !command->uses_socket))
	{
		return usage();
	}
	if (nullptr == command->run)
	{
		std::cerr << "vpnctl: " << command->name << ": not implemented yet\n";
		return EXIT_USAGE;
	}
	return command->run(args.subspan(1));
}

} // namespace

int usage()
{
	std::cerr << "usage:\n"
	             "  vpnctl [-s <socket_path>] status | get <key> | set <key> <value> | disconnect\n"
	             "  vpnctl [-s <socket_path>] fingerprint accept|reject\n"
	             "  vpnctl [-s <socket_path>] watch\n"
	             "  vpnctl keygen <out_path>\n"
	             "  vpnctl import <bundle> [--dir /etc/vpnclient] [--force]\n";
	return EXIT_USAGE;
}

} // namespace vpnctl

int main(int argc, char** argv)
{
	try
	{
		const std::vector<std::string_view> args(argv + std::min(argc, 1), argv + argc);

		return vpnctl::run(args);
	}
	catch (const std::exception& error)
	{
		(void)std::fprintf(stderr, "vpnctl: %s\n", error.what());
		return vpnctl::EXIT_ERROR;
	}
}
