/**
 * @file commands.hpp
 * @brief The vpnctl commands: SRD/docs/04-config-and-control.md §5. main.cpp lists them in a table.
 */
#ifndef VPNCTL_COMMANDS_HPP
#define VPNCTL_COMMANDS_HPP

#include "output.hpp"

#include <array>
#include <span>
#include <string>
#include <string_view>

namespace vpnctl
{

/** Exit codes of the program. */
inline constexpr int EXIT_OK = 0;
inline constexpr int EXIT_ERROR = 1;
inline constexpr int EXIT_USAGE = 2; /**< Wrong usage, or no connection to the client. */

/** Arguments after the command name. */
using Args = std::span<const std::string_view>;

/** The client's control socket when -s isn't given. */
inline constexpr std::string_view DEFAULT_SOCKET = "/run/vpnclient/control.sock";

/**
 * Every setting `get` can read, in the order of the client's config file
 * (SRD/docs/04-config-and-control.md §2). `vpnctl get` without a key asks for each of them.
 * tests/unit/cli checks the list against the client's own.
 */
inline constexpr std::array<std::string_view, 19> SETTING_KEYS{
	"server.ip",
	"server.tcp_port",
	"server.udp_port",
	"tunnel.udp_enabled",
	"tunnel.dns_servers",
	"tunnel.kill_switch",
	"tunnel.tun_offload",
	"tunnel.udp_offload",
	"tunnel.ack_spacing",
	"tunnel.udp_silent_drop",
	"tunnel.rekey_interval_s",
	"tunnel.post_quantum",
	"logging.level",
	"logging.file",
	"paths.client_key",
	"paths.known_hosts",
	"paths.control_socket",
	"paths.control_socket_group",
	"paths.state_file",
};

/**
 * @brief Prints how to use the program to stderr. In JSON it also prints
 *        `{"error":"usage","text":""}` to stdout.
 * @param format The output format.
 * @return EXIT_USAGE.
 */
int usage(Format format);

/**
 * @brief `keygen <out_path>`: writes a new key file and prints its public key. JSON:
 *        `{"public_key":"ed25519 <base64>"}`; a failure is `keygen_failed`.
 * @param format The output format.
 * @param args Arguments.
 * @return EXIT_OK; EXIT_ERROR when the file exists or can't be written; EXIT_USAGE.
 */
int keygen(Format format, Args args);

/**
 * @brief `import <bundle> [--dir <dir>] [--force]`: installs a user bundle made by the server.
 *        JSON: `{"name":"<user>","dir":"<absolute dir>"}`; a failure is `import_failed`.
 * @param format The output format.
 * @param args Arguments.
 * @return EXIT_OK; EXIT_ERROR when the bundle is bad, a file is in the way or writing fails;
 *         EXIT_USAGE.
 */
int import_bundle(Format format, Args args);

/**
 * @brief The commands over the control socket (SRD/docs/04-config-and-control.md §4): status,
 *        get [<key>], set, disconnect, fingerprint accept|reject, and watch, which subscribes and
 *        prints events until the client stops. `get` without a key asks for every SETTING_KEYS
 *        entry over one connection and skips those the client calls unknown_key.
 * @param format The output format.
 * @param socket The socket path.
 * @param command The command name.
 * @param args Its arguments.
 * @return EXIT_OK; EXIT_ERROR for an ERR reply; EXIT_USAGE for wrong usage or when the client
 *         can't be reached.
 */
int control(Format format, const std::string& socket, std::string_view command, Args args);

} // namespace vpnctl

#endif // VPNCTL_COMMANDS_HPP
