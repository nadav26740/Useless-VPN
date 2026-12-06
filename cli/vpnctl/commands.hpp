/**
 * @file commands.hpp
 * @brief The vpnctl commands: SRD/docs/04-config-and-control.md §5. main.cpp lists them in a table.
 */
#ifndef VPNCTL_COMMANDS_HPP
#define VPNCTL_COMMANDS_HPP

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
 * @brief Prints how to use the program to stderr.
 * @return EXIT_USAGE.
 */
int usage();

/**
 * @brief `keygen <out_path>`: writes a new key file and prints its public key.
 * @param args Arguments.
 * @return EXIT_OK; EXIT_ERROR when the file exists or can't be written; EXIT_USAGE.
 */
int keygen(Args args);

/**
 * @brief `import <bundle> [--dir <dir>] [--force]`: installs a user bundle made by the server.
 * @param args Arguments.
 * @return EXIT_OK; EXIT_ERROR when the bundle is bad, a file is in the way or writing fails;
 *         EXIT_USAGE.
 */
int import_bundle(Args args);

/**
 * @brief The commands over the control socket (SRD/docs/04-config-and-control.md §4): status, get,
 *        set, disconnect, fingerprint accept|reject, and watch, which subscribes and prints events
 *        until the client stops.
 * @param socket The socket path.
 * @param command The command name.
 * @param args Its arguments.
 * @return EXIT_OK; EXIT_ERROR for an ERR reply, printed to stderr; EXIT_USAGE for wrong usage or
 *         when the client can't be reached.
 */
int control(const std::string& socket, std::string_view command, Args args);

} // namespace vpnctl

#endif // VPNCTL_COMMANDS_HPP
