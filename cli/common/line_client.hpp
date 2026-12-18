/**
 * @file line_client.hpp
 * @brief One command over a control or admin socket, for vpnctl and vpnserverctl
 *        (SRD/docs/04-config-and-control.md §4, SRD/docs/10-server-config-and-admin.md §6).
 */
#ifndef CLI_LINE_CLIENT_HPP
#define CLI_LINE_CLIENT_HPP

#include "vpn/error.hpp"
#include "vpn/line_proto.hpp"
#include "vpn/unique_fd.hpp"

#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cli
{

/** Why a command got no reply. */
struct Failure
{
	std::string text; /**< A readable message. */
	int sys_errno = 0; /**< errno of a failed connect(), e.g. ENOENT or EACCES; 0 otherwise. */
};

/** A whole reply. */
struct LineReply
{
	bool ok = false;               /**< OK or ERR. */
	std::string text;              /**< What follows "OK " or "ERR ". For a list: "count=<n>". */
	std::vector<std::string> rows; /**< A list's ROW lines without "ROW ". */
};

/**
 * @brief Connects, sends one command and reads its reply.
 * @param path Socket path.
 * @param fields The command and its arguments. None may be empty or hold whitespace.
 * @param list Whether the reply is a list: "OK count=<n>" and n ROW lines.
 * @param reply Receives the reply.
 * @param failure Receives why on failure.
 * @return Err::ok; Err::invalid for a field that can't be sent; Err::io when the socket can't be
 *         reached (failure.sys_errno says why when connect() refused) or a send fails;
 *         Err::timeout after 10 s without a reply; Err::closed when the server closed before
 *         replying; or Err::protocol for a reply that isn't one.
 */
vpn::Err request(const std::string& path, std::span<const std::string_view> fields, bool list,
                 LineReply& reply, Failure& failure);

/**
 * @brief Connects, sends one command, reads its reply and, after OK, passes every line that
 *        follows to on_line until the other side closes. For `subscribe`: it waits without a
 *        time limit after the reply.
 * @param path Socket path.
 * @param fields The command and its arguments, as for request().
 * @param reply Receives the reply. Nothing follows an ERR.
 * @param on_line Gets each line, e.g. "EVENT state RUNNING".
 * @param failure Receives why on failure.
 * @return Err::ok once the other side closed, or after an ERR reply; otherwise the failures of
 *         request().
 */
vpn::Err stream(const std::string& path, std::span<const std::string_view> fields, LineReply& reply,
                const std::function<void(std::string_view line)>& on_line, Failure& failure);

/** One connection for several commands in a row, each with a one-line reply. */
class Connection
{
public:
	/**
	 * @brief Connects.
	 * @param path Socket path.
	 * @param failure Receives why on failure.
	 * @return Err::ok; Err::io when the socket can't be reached (failure.sys_errno says why).
	 */
	vpn::Err open(const std::string& path, Failure& failure);

	/**
	 * @brief Sends one command and waits for its OK or ERR line. Not for lists or `subscribe`.
	 * @param fields The command and its arguments, as for request().
	 * @param reply Receives the reply.
	 * @param failure Receives why on failure.
	 * @return As request(). Err::closed also when open() didn't succeed.
	 */
	vpn::Err ask(std::span<const std::string_view> fields, LineReply& reply, Failure& failure);

private:
	vpn::UniqueFd fd_;
	vpn::line::Reader reader_;
};

/**
 * @brief Formats rows of `key=value` fields as a table with a header, columns separated by two
 *        spaces. Rows whose keys differ from the first row's are printed as they are.
 * @param rows The rows.
 * @return The table, one line per row plus the header, each ending in '\n'. Empty without rows.
 */
std::string format_table(std::span<const std::string> rows);

} // namespace cli

#endif // CLI_LINE_CLIENT_HPP
