/**
 * @file output.hpp
 * @brief How vpnctl reports results and failures, as text or as JSON
 *        (SRD/docs/04-config-and-control.md §5).
 *
 * In JSON every answer, event and failure is one flat object on one line on stdout; only the usage
 * text goes to stderr. In text a failure is `vpnctl: <text>` on stderr, as before JSON existed.
 */
#ifndef VPNCTL_OUTPUT_HPP
#define VPNCTL_OUTPUT_HPP

#include "../common/line_client.hpp"
#include "vpn/error.hpp"
#include "vpn/json.hpp"

#include <cstdint>
#include <string_view>

namespace vpnctl
{

/** What --format chose. */
enum class Format : std::uint8_t
{
	text,
	json
};

/** Error codes of exit 2 in JSON (exit 1 uses the client's ERR code). */
inline constexpr std::string_view CODE_NO_ACCESS = "no_access";
inline constexpr std::string_view CODE_NOT_RUNNING = "not_running";
inline constexpr std::string_view CODE_USAGE = "usage";
inline constexpr std::string_view CODE_IO = "io";

/**
 * @brief Prints one JSON object as a line on stdout and flushes it.
 * @param object The object.
 * @return Whether stdout took it.
 */
bool print(const vpn::json::Object& object);

/**
 * @brief Reports a failure. Text: `vpnctl: <text>` on stderr. JSON:
 *        `{"error":"<code>","text":"<text>"}` on stdout.
 * @param format The output format.
 * @param exit_code What to return.
 * @param code The JSON error code. Not printed in text.
 * @param text Free text. May be empty.
 * @return exit_code.
 */
int fail(Format format, int exit_code, std::string_view code, std::string_view text);

/**
 * @brief Reports an ERR reply from the client: exit 1, with the client's code as it is.
 * @param format The output format.
 * @param reply_text What follows "ERR ": `<code> [text]`.
 * @return EXIT_ERROR.
 */
int refused(Format format, std::string_view reply_text);

/**
 * @brief Reports a command that got no reply: exit 2.
 * @param format The output format.
 * @param err What the line client returned.
 * @param failure Its message, and the errno of a refused connect().
 * @return EXIT_USAGE.
 */
int unreachable(Format format, vpn::Err err, const cli::Failure& failure);

/**
 * @brief Picks the JSON code of a command that got no reply.
 * @param err What the line client returned.
 * @param sys_errno failure.sys_errno.
 * @return CODE_USAGE for an argument that can't be sent (Err::invalid); CODE_NO_ACCESS for
 *         EACCES and EPERM; CODE_NOT_RUNNING for ENOENT and ECONNREFUSED; CODE_IO otherwise.
 */
std::string_view unreachable_code(vpn::Err err, int sys_errno) noexcept;

} // namespace vpnctl

#endif // VPNCTL_OUTPUT_HPP
