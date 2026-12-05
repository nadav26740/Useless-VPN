#include "vpn/bundle.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/secret.hpp"

#include <algorithm>
#include <format>
#include <utility>

namespace vpn::bundle
{

namespace
{

constexpr std::string_view BUNDLE_BEGIN = "-----BEGIN USELESS-VPN BUNDLE v1-----";
constexpr std::string_view BUNDLE_END = "-----END USELESS-VPN BUNDLE v1-----";
constexpr std::string_view KEY_BEGIN = "-----BEGIN CLIENT_KEY-----";
constexpr std::string_view KEY_END = "-----END CLIENT_KEY-----";
constexpr std::string_view HOSTS_BEGIN = "-----BEGIN KNOWN_HOSTS-----";
constexpr std::string_view HOSTS_END = "-----END KNOWN_HOSTS-----";
constexpr std::string_view CONF_BEGIN = "-----BEGIN CLIENT_CONF-----";
constexpr std::string_view CONF_END = "-----END CLIENT_CONF-----";
constexpr std::string_view MARKER = "-----";
constexpr std::string_view NAME_FIELD = "name: ";
constexpr std::string_view CREATED_FIELD = "created: ";

/** @brief Cuts the first line off a text, without its newline or CRLF. */
std::string_view take_line(std::string_view& rest)
{
	std::string_view line = keyfile::next_line(rest);

	if (line.ends_with('\r'))
	{
		line.remove_suffix(1);
	}
	return line;
}

/** @brief Stores one header line. Fails on unknown and repeated fields and on bad values. */
bool parse_header(std::string_view line, Bundle& out)
{
	if (line.starts_with(NAME_FIELD) && out.name.empty())
	{
		out.name = line.substr(NAME_FIELD.size());
		return valid_name(out.name);
	}
	if (line.starts_with(CREATED_FIELD) && out.created.empty())
	{
		out.created = line.substr(CREATED_FIELD.size());
		return !out.created.empty() && MAX_CREATED >= out.created.size();
	}
	return false;
}

/** @brief Parses everything up to the marker that starts the first section. */
bool parse_headers(std::string_view& rest, Bundle& out)
{
	std::string_view line = take_line(rest);

	if (BUNDLE_BEGIN != line)
	{
		return false;
	}
	for (line = take_line(rest); KEY_BEGIN != line; line = take_line(rest))
	{
		if (!parse_header(line, out))
		{
			return false;
		}
	}
	return !out.name.empty() && !out.created.empty();
}

/** @brief Parses the client.conf lines and their end marker. */
bool parse_conf(std::string_view& rest, Bundle& out)
{
	std::string_view line = take_line(rest);

	while (!line.starts_with(MARKER) && !rest.empty())
	{
		// A CR left after the CRLF wouldn't survive writing the bundle again.
		if (std::string_view::npos != line.find('\r'))
		{
			return false;
		}
		out.client_conf.append(line) += '\n';
		line = take_line(rest);
	}
	return CONF_END == line;
}

} // namespace

bool valid_name(std::string_view name) noexcept
{
	return !name.empty() && MAX_NAME >= name.size() &&
	       std::ranges::all_of(name,
	                           [](char c)
	                           {
		                           return ('a' <= c && 'z' >= c) || ('0' <= c && '9' >= c) ||
		                                  '_' == c || '-' == c;
	                           });
}

std::string format_time(std::chrono::system_clock::time_point time)
{
	return std::format("{:%FT%TZ}", std::chrono::floor<std::chrono::seconds>(time));
}

std::string make_client_conf(std::string_view server_ip, std::uint16_t tcp_port,
                             std::uint16_t udp_port)
{
	return std::format("[server]\n"
	                   "ip = {}\n"
	                   "tcp_port = {}\n"
	                   "udp_port = {}\n"
	                   "[tunnel]\n"
	                   "udp_enabled = true\n"
	                   "dns_servers =\n"
	                   "kill_switch = false\n"
	                   "udp_silent_drop = true\n"
	                   "rekey_interval_s = 300\n"
	                   "[logging]\n"
	                   "level = info\n"
	                   "file =\n"
	                   "[paths]\n"
	                   "client_key = /etc/vpnclient/client_key\n"
	                   "known_hosts = /etc/vpnclient/known_hosts\n"
	                   "control_socket = /run/vpnclient/control.sock\n"
	                   "state_file = /var/lib/vpnclient/state\n",
	                   server_ip, tcp_port, udp_port);
}

Err serialize(const Bundle& bundle, std::string& out)
{
	const bool needs_newline = !bundle.client_conf.empty() && !bundle.client_conf.ends_with('\n');
	const std::string head = std::format("{}\n{}{}\n{}{}\n{}\n", BUNDLE_BEGIN, NAME_FIELD, bundle.name,
	                                     CREATED_FIELD, bundle.created, KEY_BEGIN);
	const std::string tail =
	    std::format("\n{}\n{}\n{}\n{}\n{}\n{}{}{}\n{}\n", KEY_END, HOSTS_BEGIN,
	                keyfile::known_host_text(bundle.server), HOSTS_END, CONF_BEGIN, bundle.client_conf,
	                needs_newline ? "\n" : "", CONF_END, BUNDLE_END);
	std::string text;
	Bundle check;

	text.reserve(head.size() + keyfile::KEY_TEXT_SIZE + tail.size());
	text += head;
	keyfile::append_key(text, bundle.seed.span());
	text += tail;
	// Parsing the result catches every bad field, also text that would smuggle in a marker.
	if (Err::ok != parse(text, check))
	{
		wipe(text);
		return Err::invalid;
	}
	out = std::move(text);
	return Err::ok;
}

Err parse(std::string_view text, Bundle& out)
{
	Bundle parsed;

	if (MAX_SIZE < text.size() || std::string_view::npos != text.find('\0') ||
	    !parse_headers(text, parsed) ||
	    Err::ok != keyfile::decode_key(take_line(text), parsed.seed.span()) ||
	    KEY_END != take_line(text) || HOSTS_BEGIN != take_line(text) ||
	    Err::ok != keyfile::parse_known_host(take_line(text), parsed.server) ||
	    HOSTS_END != take_line(text) || CONF_BEGIN != take_line(text) || !parse_conf(text, parsed) ||
	    BUNDLE_END != take_line(text) || std::string_view::npos != text.find_first_not_of("\r\n"))
	{
		return Err::protocol;
	}
	out = std::move(parsed);
	return Err::ok;
}

Err save(const std::string& path, const Bundle& bundle)
{
	std::string text;

	if (const Err err = serialize(bundle, text); Err::ok != err)
	{
		return err;
	}
	const Err err = keyfile::save_secret(path, text, true);
	wipe(text);
	return err;
}

Err load(const std::string& path, Bundle& out)
{
	std::string text;

	if (const Err err = file::read(path, MAX_SIZE, text); Err::ok != err)
	{
		return err;
	}
	const Err err = parse(text, out);
	wipe(text);
	return err;
}

} // namespace vpn::bundle
