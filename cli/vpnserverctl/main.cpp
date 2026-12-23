/**
 * @file main.cpp
 * @brief `vpnserverctl` (SRD/docs/10-server-config-and-admin.md §7): one admin command, its reply
 *        printed without the OK and ROW prefixes, lists as a table.
 */
#include "../common/line_client.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <exception>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{

constexpr int EXIT_OK = 0;
constexpr int EXIT_ERROR = 1;
constexpr int EXIT_USAGE = 2; /**< Wrong usage, or no connection to the server. */

constexpr std::string_view DEFAULT_SOCKET = "/run/vpnserver/admin.sock";

struct Command
{
	std::string_view name;
	std::size_t arguments;
	bool list;
};

constexpr std::array COMMANDS{
	Command{ "status", 0, false },      Command{ "sessions", 0, true },
	Command{ "reload", 0, false },      Command{ "list_users", 0, true },
	Command{ "shutdown", 0, false },    Command{ "kick", 1, false },
	Command{ "create_user", 1, false }, Command{ "delete_user", 1, false },
};

int usage()
{
	std::cerr << "usage:\n"
	             "  vpnserverctl [-s <socket_path>] status | sessions | reload | list_users | "
	             "shutdown\n"
	             "  vpnserverctl [-s <socket_path>] kick <b64 pub>\n"
	             "  vpnserverctl [-s <socket_path>] create_user <name> | delete_user <name>\n"
	             "  vpnserverctl --version\n";
	return EXIT_USAGE;
}

int run(std::span<const std::string_view> args)
{
	std::string socket(DEFAULT_SOCKET);

	if (1 == args.size() && "--version" == args[0])
	{
		std::cout << "vpnserverctl " << vpn::software_version() << '\n';
		return EXIT_OK;
	}
	if (2 <= args.size() && "-s" == args[0])
	{
		socket = args[1];
		args = args.subspan(2);
	}
	if (args.empty())
	{
		return usage();
	}
	const auto* const command = std::ranges::find(COMMANDS, args[0], &Command::name);

	if (COMMANDS.end() == command || command->arguments + 1 != args.size())
	{
		return usage();
	}
	cli::LineReply reply;
	cli::Failure failure;

	if (vpn::Err::ok != cli::request(socket, args, command->list, reply, failure))
	{
		std::cerr << "vpnserverctl: " << failure.text << '\n';
		return EXIT_USAGE;
	}
	if (!reply.ok)
	{
		std::cerr << "vpnserverctl: " << reply.text << '\n';
		return EXIT_ERROR;
	}
	if (command->list)
	{
		std::cout << cli::format_table(reply.rows);
	}
	else if (!reply.text.empty())
	{
		std::cout << reply.text << '\n';
	}
	return EXIT_OK;
}

} // namespace

int main(int argc, char** argv)
{
	try
	{
		const std::vector<std::string_view> args(argv + std::min(argc, 1), argv + argc);

		return run(args);
	}
	catch (const std::exception& error)
	{
		(void)std::fprintf(stderr, "vpnserverctl: %s\n", error.what());
		return EXIT_ERROR;
	}
}
