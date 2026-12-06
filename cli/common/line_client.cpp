#include "line_client.hpp"

#include "vpn/line_proto.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace cli
{

namespace
{

using vpn::Err;

constexpr int REPLY_TIMEOUT_MS = 10000;

/** @return One `key=value` field split at its first '='. */
std::pair<std::string_view, std::string_view> split_field(std::string_view field)
{
	const std::size_t equals = field.find('=');

	if (std::string_view::npos == equals)
	{
		return { field, {} };
	}
	return { field.substr(0, equals), field.substr(equals + 1) };
}

Err connect_to(const std::string& path, vpn::UniqueFd& fd, std::string& error)
{
	sockaddr_un address{};

	if (path.size() >= sizeof(address.sun_path))
	{
		error = "socket path is too long: " + path;
		return Err::invalid;
	}
	address.sun_family = AF_UNIX;
	std::ranges::copy(path, address.sun_path);
	fd.reset(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
	if (!fd ||
	    0 != ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)))
	{
		error = "can't connect to " + path + ": " + std::strerror(errno);
		return Err::io;
	}
	return Err::ok;
}

Err send_all(int fd, std::string_view data, std::string& error)
{
	while (!data.empty())
	{
		const ssize_t sent = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);

		if (0 > sent && EINTR == errno)
		{
			continue;
		}
		if (0 > sent)
		{
			error = std::string("can't send the command: ") + std::strerror(errno);
			return Err::io;
		}
		data.remove_prefix(static_cast<std::size_t>(sent));
	}
	return Err::ok;
}

/** @brief Reads the next line, waiting at most timeout_ms for each chunk (-1: no limit). */
Err read_line(int fd, vpn::line::Reader& reader, std::string& line, std::string& error,
              int timeout_ms = REPLY_TIMEOUT_MS)
{
	for (;;)
	{
		std::string_view text;

		if (const Err err = reader.next(text); Err::ok == err)
		{
			line.assign(text);
			return Err::ok;
		}
		else if (Err::again != err)
		{
			error = "the reply has a line that is too long";
			return Err::protocol;
		}
		pollfd waiting{ fd, POLLIN, 0 };
		const int ready = ::poll(&waiting, 1, timeout_ms);

		if (0 > ready && EINTR == errno)
		{
			continue;
		}
		if (0 == ready)
		{
			error = "no reply within 10 s";
			return Err::timeout;
		}
		const std::span<char> space = reader.space();
		const ssize_t got = (0 > ready) ? -1 : ::read(fd, space.data(), space.size());

		if (0 > got && EINTR == errno)
		{
			continue;
		}
		if (0 >= got)
		{
			error = "the server closed the connection without a reply";
			return Err::closed;
		}
		reader.commit(static_cast<std::size_t>(got));
	}
}

/** @brief Checks the fields, connects and sends them as one line. */
Err send_command(const std::string& path, std::span<const std::string_view> fields,
                 vpn::UniqueFd& fd, std::string& error)
{
	std::string command;

	for (const std::string_view field : fields)
	{
		if (field.empty() || std::ranges::any_of(field, [](char c)
		                                         { return ' ' == c || '\t' == c || '\n' == c || '\r' == c; }))
		{
			error = "an argument is empty or holds whitespace";
			return Err::invalid;
		}
		command += command.empty() ? "" : " ";
		command += field;
	}
	command += '\n';
	if (fields.empty() || vpn::line::MAX_LEN < command.size())
	{
		error = "the command is empty or too long";
		return Err::invalid;
	}
	if (const Err err = connect_to(path, fd, error); Err::ok != err)
	{
		return err;
	}
	return send_all(fd.get(), command, error);
}

/** @brief Reads the OK or ERR line. @param line Receives it. */
Err read_reply(int fd, vpn::line::Reader& reader, std::string& line, LineReply& reply,
               std::string& error)
{
	if (const Err err = read_line(fd, reader, line, error); Err::ok != err)
	{
		return err;
	}
	const std::optional<vpn::line::Kind> kind = vpn::line::kind_of(line);

	if (vpn::line::Kind::ok != kind && vpn::line::Kind::err != kind)
	{
		error = "the reply isn't OK or ERR: " + line;
		return Err::protocol;
	}
	reply = {};
	reply.ok = vpn::line::Kind::ok == kind;
	reply.text = vpn::line::rest_of(line);
	return Err::ok;
}

} // namespace

Err request(const std::string& path, std::span<const std::string_view> fields, bool list,
            LineReply& reply, std::string& error)
{
	vpn::UniqueFd fd;

	if (const Err err = send_command(path, fields, fd, error); Err::ok != err)
	{
		return err;
	}
	(void)::shutdown(fd.get(), SHUT_WR); // the server still replies

	vpn::line::Reader reader;
	std::string line;

	if (const Err err = read_reply(fd.get(), reader, line, reply, error); Err::ok != err)
	{
		return err;
	}
	if (!reply.ok || !list)
	{
		return Err::ok;
	}
	const std::optional<std::size_t> count = vpn::line::parse_count(line);

	if (!count)
	{
		error = "a list reply doesn't start with count=: " + line;
		return Err::protocol;
	}
	for (std::size_t i = 0; *count > i; ++i)
	{
		if (const Err err = read_line(fd.get(), reader, line, error); Err::ok != err)
		{
			return err;
		}
		if (vpn::line::Kind::row != vpn::line::kind_of(line))
		{
			error = "a list has a line that isn't a ROW: " + line;
			return Err::protocol;
		}
		reply.rows.emplace_back(vpn::line::rest_of(line));
	}
	return Err::ok;
}

Err stream(const std::string& path, std::span<const std::string_view> fields, LineReply& reply,
           const std::function<void(std::string_view line)>& on_line, std::string& error)
{
	vpn::UniqueFd fd;

	if (const Err err = send_command(path, fields, fd, error); Err::ok != err)
	{
		return err;
	}
	vpn::line::Reader reader;
	std::string line;

	if (const Err err = read_reply(fd.get(), reader, line, reply, error); Err::ok != err)
	{
		return err;
	}
	while (reply.ok)
	{
		const Err err = read_line(fd.get(), reader, line, error, -1);

		if (Err::closed == err)
		{
			error.clear();
			break;
		}
		if (Err::ok != err)
		{
			return err;
		}
		on_line(line);
	}
	return Err::ok;
}

std::string format_table(std::span<const std::string> rows)
{
	if (rows.empty())
	{
		return {};
	}
	std::vector<std::vector<std::string_view>> cells; // [0] is the header
	std::vector<std::string_view> header;

	for (const std::string_view field : vpn::line::split(rows.front()))
	{
		header.push_back(split_field(field).first);
	}
	cells.push_back(header);
	std::vector<bool> raw(rows.size() + 1, false);

	for (std::size_t r = 0; rows.size() > r; ++r)
	{
		const std::vector<std::string_view> fields = vpn::line::split(rows[r]);
		std::vector<std::string_view> values;

		for (std::size_t c = 0; fields.size() > c; ++c)
		{
			const auto [key, value] = split_field(fields[c]);

			if (header.size() <= c || key != header[c])
			{
				break;
			}
			values.push_back(value);
		}
		raw[r + 1] = header.size() != fields.size() || header.size() != values.size();
		cells.push_back(raw[r + 1] ? std::vector<std::string_view>{ rows[r] } : values);
	}
	std::vector<std::size_t> widths(header.size(), 0);

	for (std::size_t r = 0; cells.size() > r; ++r)
	{
		for (std::size_t c = 0; !raw[r] && cells[r].size() > c; ++c)
		{
			widths[c] = std::max(widths[c], cells[r][c].size());
		}
	}
	std::string table;

	for (std::size_t r = 0; cells.size() > r; ++r)
	{
		std::string line;

		for (std::size_t c = 0; cells[r].size() > c; ++c)
		{
			line += cells[r][c];
			if (!raw[r] && c + 1 < cells[r].size())
			{
				line.append(widths[c] - cells[r][c].size() + 2, ' ');
			}
		}
		table += line;
		table += '\n';
	}
	return table;
}

} // namespace cli
