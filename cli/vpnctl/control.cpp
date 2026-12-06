#include "commands.hpp"

#include "../common/line_client.hpp"
#include "vpn/line_proto.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <string>
#include <vector>

namespace vpnctl
{

namespace
{

/** A command over the control socket and the number of its arguments. */
struct SocketCommand
{
	std::string_view name;
	std::size_t args;
};

constexpr std::array SOCKET_COMMANDS{
	SocketCommand{ "status", 0 },      SocketCommand{ "get", 1 },   SocketCommand{ "set", 2 },
	SocketCommand{ "disconnect", 0 },  SocketCommand{ "fingerprint", 1 },
	SocketCommand{ "watch", 0 },
};

/** @brief `watch`: subscribes and prints events until the client stops or Ctrl+C. */
int watch(const std::string& socket, std::span<const std::string_view> fields)
{
	cli::LineReply reply;
	std::string error;

	if (vpn::Err::ok != cli::stream(socket, fields, reply,
	                                [](std::string_view line)
	                                { std::cout << vpn::line::rest_of(line) << '\n' << std::flush; },
	                                error))
	{
		std::cerr << "vpnctl: " << error << '\n';
		return EXIT_USAGE;
	}
	if (!reply.ok)
	{
		std::cerr << "vpnctl: " << reply.text << '\n';
		return EXIT_ERROR;
	}
	return EXIT_OK;
}

} // namespace

int control(const std::string& socket, std::string_view command, Args args)
{
	const auto* const found = std::ranges::find(SOCKET_COMMANDS, command, &SocketCommand::name);

	if (SOCKET_COMMANDS.end() == found || found->args != args.size() ||
	    ("fingerprint" == command && "accept" != args[0] && "reject" != args[0]))
	{
		return usage();
	}
	std::vector<std::string_view> fields{ ("watch" == command) ? "subscribe" : command };

	fields.insert(fields.end(), args.begin(), args.end());
	if ("watch" == command)
	{
		return watch(socket, fields);
	}
	cli::LineReply reply;
	std::string error;

	if (vpn::Err::ok != cli::request(socket, fields, false, reply, error))
	{
		std::cerr << "vpnctl: " << error << '\n';
		return EXIT_USAGE;
	}
	if (!reply.ok)
	{
		std::cerr << "vpnctl: " << reply.text << '\n';
		return EXIT_ERROR;
	}
	if ("status" == command) // one field per line
	{
		std::ranges::replace(reply.text, ' ', '\n');
	}
	if (!reply.text.empty())
	{
		std::cout << reply.text << '\n';
	}
	return EXIT_OK;
}

} // namespace vpnctl
