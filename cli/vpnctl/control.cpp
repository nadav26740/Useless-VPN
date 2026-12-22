#include "commands.hpp"

#include "../common/line_client.hpp"
#include "vpn/json.hpp"
#include "vpn/line_proto.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vpnctl
{

namespace
{

/** A command over the control socket and how many arguments it takes. */
struct SocketCommand
{
	std::string_view name;
	std::size_t min_args;
	std::size_t max_args;
};

constexpr std::array SOCKET_COMMANDS{
	SocketCommand{ "status", 0, 0 },     SocketCommand{ "get", 0, 1 },
	SocketCommand{ "set", 2, 2 },        SocketCommand{ "disconnect", 0, 0 },
	SocketCommand{ "fingerprint", 1, 1 }, SocketCommand{ "watch", 0, 0 },
};

/** `status` fields that are numbers in JSON. */
constexpr std::array<std::string_view, 7> NUMBERS{ "rx_packets", "tx_packets", "dropped",
	                                               "reconnects", "rx_bytes",   "tx_bytes",
	                                               "protocol" };

/** What `status` and `get` print for a value that isn't there. */
constexpr std::string_view NONE = "none";

/** @return A field split at its first '=': key and value. The value is empty without one. */
std::pair<std::string_view, std::string_view> split_field(std::string_view field)
{
	const std::size_t equals = field.find('=');

	if (std::string_view::npos == equals)
	{
		return { field, {} };
	}
	return { field.substr(0, equals), field.substr(equals + 1) };
}

/** @return The first word of text, which loses it and the space after it. */
std::string_view take_word(std::string_view& text)
{
	const std::size_t space = text.find(' ');
	const std::string_view word = text.substr(0, space);

	text = (std::string_view::npos == space) ? std::string_view() : text.substr(space + 1);
	return word;
}

/** @return The decimal number in text, or nothing when it isn't one. */
std::optional<std::uint64_t> parse_number(std::string_view text)
{
	std::uint64_t value = 0;
	const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);

	if (text.empty() || std::errc() != error || text.data() + text.size() != end)
	{
		return std::nullopt;
	}
	return value;
}

/** @brief `status` as JSON: `none` is null, NUMBERS are numbers, everything else a string. */
vpn::json::Object status_json(std::string_view reply_text)
{
	vpn::json::Object object;

	for (const std::string_view field : vpn::line::split(reply_text))
	{
		const auto [key, value] = split_field(field);
		const std::optional<std::uint64_t> number = parse_number(value);

		if (NONE == value)
		{
			object.null(key);
		}
		else if (number && NUMBERS.end() != std::ranges::find(NUMBERS, key))
		{
			object.number(key, *number);
		}
		else
		{
			object.string(key, value);
		}
	}
	return object;
}

/**
 * @brief An event as JSON (SRD/docs/04-config-and-control.md §5). An event this vpnctl doesn't
 *        know, or one with missing fields, is `{"event":"<name>","text":"<the rest>"}`.
 * @param event The line without "EVENT ", e.g. "state RUNNING".
 */
vpn::json::Object event_json(std::string_view event)
{
	std::string_view rest = event;
	const std::string_view name = take_word(rest);
	const std::string_view after_name = rest;
	vpn::json::Object object;

	object.string("event", name);
	if ("state" == name && !rest.empty())
	{
		return object.string("state", rest);
	}
	if ("fingerprint" == name)
	{
		const std::string_view server = take_word(rest);

		if (!server.empty() && !rest.empty())
		{
			return object.string("server", server).string("fingerprint", rest);
		}
	}
	else if ("transport" == name)
	{
		const std::string_view transport = take_word(rest);

		if (!transport.empty())
		{
			return object.string("transport", transport).string("reason", rest);
		}
	}
	else if ("setting" == name)
	{
		const std::string_view key = take_word(rest);
		const std::string_view result = take_word(rest);

		if (!key.empty() && ("applied" == result || "rejected" == result))
		{
			return object.string("key", key).string("result", result).string("reason", rest);
		}
	}
	else if ("reconnect" == name)
	{
		const std::optional<std::uint64_t> delay_ms = parse_number(take_word(rest));

		if (delay_ms)
		{
			return object.number("delay_ms", *delay_ms).string("reason", rest);
		}
	}
	return vpn::json::Object().string("event", name).string("text", after_name);
}

/** @brief `watch`: subscribes and prints events until the client stops or Ctrl+C. */
int watch(Format format, const std::string& socket)
{
	constexpr std::array<std::string_view, 1> SUBSCRIBE{ "subscribe" };
	cli::LineReply reply;
	cli::Failure failure;
	const auto on_line = [format](std::string_view line)
	{
		const std::string_view event = vpn::line::rest_of(line);

		if (Format::json == format)
		{
			(void)print(event_json(event));
			return;
		}
		std::cout << event << '\n' << std::flush;
	};

	if (const vpn::Err err = cli::stream(socket, SUBSCRIBE, reply, on_line, failure);
	    vpn::Err::ok != err)
	{
		return unreachable(format, err, failure);
	}
	return reply.ok ? EXIT_OK : refused(format, reply.text);
}

/** @brief `get` without a key: every setting over one connection, then prints them all. */
int get_all(Format format, const std::string& socket)
{
	cli::Connection connection;
	cli::Failure failure;
	std::vector<std::pair<std::string_view, std::string>> settings;

	if (const vpn::Err err = connection.open(socket, failure); vpn::Err::ok != err)
	{
		return unreachable(format, err, failure);
	}
	for (const std::string_view key : SETTING_KEYS)
	{
		const std::array<std::string_view, 2> fields{ "get", key };
		cli::LineReply reply;

		if (const vpn::Err err = connection.ask(fields, reply, failure); vpn::Err::ok != err)
		{
			return unreachable(format, err, failure);
		}
		std::string_view code = reply.text;

		if (!reply.ok && "unknown_key" == take_word(code))
		{
			continue; // a client older than this vpnctl
		}
		if (!reply.ok)
		{
			return refused(format, reply.text);
		}
		settings.emplace_back(key, split_field(reply.text).second);
	}
	if (Format::text == format)
	{
		for (const auto& [key, value] : settings)
		{
			std::cout << key << '=' << value << '\n';
		}
		return EXIT_OK;
	}
	vpn::json::Object values;

	for (const auto& [key, value] : settings)
	{
		values.string(key, value);
	}
	(void)print(vpn::json::Object().object("settings", values));
	return EXIT_OK;
}

/** @brief Prints an OK reply to `command`. */
void print_ok(Format format, std::string_view command, std::string& reply_text)
{
	if (Format::json == format)
	{
		if ("status" == command)
		{
			(void)print(status_json(reply_text));
		}
		else if ("get" == command)
		{
			const auto [key, value] = split_field(reply_text);

			(void)print(vpn::json::Object().string("key", key).string("value", value));
		}
		else
		{
			(void)print(vpn::json::Object().boolean("ok", true));
		}
		return;
	}
	if ("status" == command) // one field per line
	{
		std::ranges::replace(reply_text, ' ', '\n');
	}
	if (!reply_text.empty())
	{
		std::cout << reply_text << '\n';
	}
}

} // namespace

int control(Format format, const std::string& socket, std::string_view command, Args args)
{
	const auto* const found = std::ranges::find(SOCKET_COMMANDS, command, &SocketCommand::name);

	if (SOCKET_COMMANDS.end() == found || found->min_args > args.size() ||
	    found->max_args < args.size() ||
	    ("fingerprint" == command && "accept" != args[0] && "reject" != args[0]))
	{
		return usage(format);
	}
	if ("watch" == command)
	{
		return watch(format, socket);
	}
	if ("get" == command && args.empty())
	{
		return get_all(format, socket);
	}
	std::vector<std::string_view> fields{ command };
	cli::LineReply reply;
	cli::Failure failure;

	fields.insert(fields.end(), args.begin(), args.end());
	if (const vpn::Err err = cli::request(socket, fields, false, reply, failure); vpn::Err::ok != err)
	{
		return unreachable(format, err, failure);
	}
	if (!reply.ok)
	{
		return refused(format, reply.text);
	}
	print_ok(format, command, reply.text);
	return EXIT_OK;
}

} // namespace vpnctl
