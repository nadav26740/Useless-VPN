#include "commands.hpp"
#include "vpn/version.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <exception>
#include <iostream>
#include <optional>
#include <vector>

namespace vpnctl
{

namespace
{

struct Command
{
	std::string_view name;
	int (*run)(Format format, Args args); /**< nullptr for a command over the control socket. */
};

constexpr std::array COMMANDS{
	Command{ "status", nullptr },      Command{ "get", nullptr },   Command{ "set", nullptr },
	Command{ "disconnect", nullptr },  Command{ "fingerprint", nullptr },
	Command{ "watch", nullptr },       Command{ "keygen", keygen }, Command{ "import", import_bundle },
};

/** The options before the command. */
struct Options
{
	std::optional<std::string> socket;
	std::optional<Format> format;
	bool version = false;
};

/**
 * @brief Reads the options before the command: `-s <path>`, `--format=text|json` and `--version`, in
 *        any order, each at most once.
 * @param args All arguments. Receives what follows the options.
 * @param out Receives the options.
 * @return false when an option is wrong or repeated.
 */
bool parse_options(Args& args, Options& out)
{
	while (!args.empty() && args[0].starts_with('-'))
	{
		if ("-s" == args[0] && 2 <= args.size() && !out.socket)
		{
			out.socket = std::string(args[1]);
			args = args.subspan(2);
		}
		else if (("--format=json" == args[0] || "--format=text" == args[0]) && !out.format)
		{
			out.format = ("--format=json" == args[0]) ? Format::json : Format::text;
			args = args.subspan(1);
		}
		else if ("--version" == args[0] && !out.version)
		{
			out.version = true;
			args = args.subspan(1);
		}
		else
		{
			return false;
		}
	}
	return true;
}

/** @brief Prints the version of vpnctl itself. The client's is its own `--version`. */
int print_version(Format format)
{
	if (Format::json == format)
	{
		return print(vpn::json::Object().string("version", vpn::software_version())) ? EXIT_OK : EXIT_ERROR;
	}
	std::cout << "vpnctl " << vpn::software_version() << '\n';
	return EXIT_OK;
}

/**
 * @brief Finds and runs the command.
 * @param args The arguments.
 * @param format Receives the output format as soon as it is known, for main's last resort.
 */
int run(Args args, Format& format)
{
	Options options;
	const bool parsed = parse_options(args, options);

	format = options.format.value_or(Format::text);
	if (parsed && options.version && args.empty() && !options.socket)
	{
		return print_version(format);
	}
	if (!parsed || options.version || args.empty())
	{
		return usage(format);
	}
	const auto* const command = std::ranges::find(COMMANDS, args[0], &Command::name);

	if (COMMANDS.end() == command || (options.socket && nullptr != command->run))
	{
		return usage(format);
	}
	if (nullptr == command->run)
	{
		return control(format, options.socket.value_or(std::string(DEFAULT_SOCKET)), command->name,
		               args.subspan(1));
	}
	return command->run(format, args.subspan(1));
}

} // namespace

int usage(Format format)
{
	std::cerr << "usage:\n"
	             "  vpnctl [--format=json] [-s <socket_path>] status | get [<key>] | set <key> <value>\n"
	             "  vpnctl [--format=json] [-s <socket_path>] disconnect | fingerprint accept|reject\n"
	             "  vpnctl [--format=json] [-s <socket_path>] watch\n"
	             "  vpnctl [--format=json] keygen <out_path>\n"
	             "  vpnctl [--format=json] import <bundle> [--dir /etc/vpnclient] [--force]\n"
	             "  vpnctl [--format=json] --version\n";
	if (Format::json == format)
	{
		(void)print(vpn::json::Object().string("error", CODE_USAGE).string("text", ""));
	}
	return EXIT_USAGE;
}

} // namespace vpnctl

int main(int argc, char** argv)
{
	vpnctl::Format format = vpnctl::Format::text;

	try
	{
		const std::vector<std::string_view> args(argv + std::min(argc, 1), argv + argc);

		return vpnctl::run(args, format);
	}
	catch (const std::exception& error)
	{
		if (vpnctl::Format::json == format)
		{
			return vpnctl::fail(format, vpnctl::EXIT_ERROR, "internal", error.what());
		}
		(void)std::fprintf(stderr, "vpnctl: %s\n", error.what());
		return vpnctl::EXIT_ERROR;
	}
}
