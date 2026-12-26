#include "vpn/server/server_settings.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/ini.hpp"
#include "vpn/server/udp_pacer.hpp"
#include "vpn/values.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <thread>

namespace vpn::server
{

namespace
{

constexpr std::uint32_t MAX_PORT = 65535;
constexpr std::uint32_t MAX_SLOTS = 253;
constexpr std::uint32_t MAX_LIMIT = 65535;
constexpr std::uint32_t MAX_LEASE_MINUTES = 10080; // a week
constexpr std::uint32_t DEFAULT_MAX_WORKERS = 4;

using Setter = bool (*)(ServerSettings&, const std::string&);

struct Key
{
	std::string_view section;
	std::string_view name;
	Setter set;
};

template <class T>
bool number(T& out, const std::string& text, std::uint32_t min, std::uint32_t max)
{
	const auto value = values::parse_number(text, min, max);

	if (value)
	{
		out = static_cast<T>(*value);
	}
	return value.has_value();
}

bool ip(TunConfig::Ip4& out, const std::string& text)
{
	const auto value = values::parse_ip4(text);

	if (value)
	{
		out = *value;
	}
	return value.has_value();
}

bool boolean(bool& out, const std::string& text)
{
	const auto value = ini::parse_bool(text);

	if (value)
	{
		out = *value;
	}
	return value.has_value();
}

bool path(std::string& out, const std::string& text)
{
	out = text;
	return !text.empty();
}

/** @brief Parses "a.b.c.0/24". */
bool subnet(TunConfig::Ip4& out, const std::string& text)
{
	const std::size_t slash = text.find('/');
	const auto address =
	    values::parse_ip4(std::string_view(text).substr(0, std::min(slash, text.size())));

	if (std::string::npos == slash || "24" != text.substr(slash + 1) || !address ||
	    0 != address->back())
	{
		return false;
	}
	out = *address;
	return true;
}

/** @brief Parses "prefix::/64" with a zero host part. */
bool subnet6(std::array<std::uint8_t, 16>& out, const std::string& text)
{
	const std::size_t slash = text.find('/');
	std::array<std::uint8_t, 16> address{};

	if (std::string::npos == slash || "64" != text.substr(slash + 1) ||
	    1 != ::inet_pton(AF_INET6, text.substr(0, slash).c_str(), address.data()) ||
	    std::any_of(address.begin() + 8, address.end(), [](std::uint8_t b) { return 0 != b; }))
	{
		return false;
	}
	out = address;
	return true;
}

const std::array KEYS{
	Key{ "server", "listen", [](ServerSettings& s, const std::string& v) { return ip(s.listen, v); } },
	Key{ "server", "tcp_port",
	     [](ServerSettings& s, const std::string& v) { return number(s.tcp_port, v, 1, MAX_PORT); } },
	Key{ "server", "udp_port",
	     [](ServerSettings& s, const std::string& v) { return number(s.udp_port, v, 1, MAX_PORT); } },
	Key{ "server", "public_address",
	     [](ServerSettings& s, const std::string& v) { return ip(s.public_address, v); } },
	Key{ "server", "max_clients",
	     [](ServerSettings& s, const std::string& v)
	     { return number(s.max_clients, v, 1, MAX_SLOTS); } },
	Key{ "server", "workers",
	     [](ServerSettings& s, const std::string& v)
	     {
		     s.workers = 0;
		     return v.empty() || number(s.workers, v, 1, proto::MAX_WORKERS);
	     } },
	Key{ "server", "post_quantum",
	     [](ServerSettings& s, const std::string& v)
	     {
		     const auto mode = parse_post_quantum(v);

		     s.post_quantum = mode.value_or(s.post_quantum);
		     return mode.has_value();
	     } },
	Key{ "network", "subnet",
	     [](ServerSettings& s, const std::string& v) { return subnet(s.subnet, v); } },
	Key{ "network", "mtu",
	     [](ServerSettings& s, const std::string& v)
	     { return number(s.mtu, v, proto::MIN_MTU, proto::MAX_MTU); } },
	Key{ "network", "ipv6_enabled",
	     [](ServerSettings& s, const std::string& v) { return boolean(s.ipv6_enabled, v); } },
	Key{ "network", "subnet6",
	     [](ServerSettings& s, const std::string& v) { return subnet6(s.subnet6, v); } },
	Key{ "network", "egress_interface",
	     [](ServerSettings& s, const std::string& v)
	     {
		     s.egress_interface = v;
		     return true;
	     } },
	Key{ "network", "dns_servers",
	     [](ServerSettings& s, const std::string& v)
	     {
		     auto list = values::parse_ip4_list(v, TunConfig::MAX_DNS);

		     if (list)
		     {
			     s.dns_servers = std::move(*list);
		     }
		     return list.has_value();
	     } },
	Key{ "network", "allow_client_to_client",
	     [](ServerSettings& s, const std::string& v)
	     { return boolean(s.allow_client_to_client, v); } },
	Key{ "network", "tun_offload",
	     [](ServerSettings& s, const std::string& v) { return boolean(s.tun_offload, v); } },
	Key{ "network", "udp_offload",
	     [](ServerSettings& s, const std::string& v) { return boolean(s.udp_offload, v); } },
	Key{ "limits", "handshakes_in_progress",
	     [](ServerSettings& s, const std::string& v)
	     { return number(s.handshakes_in_progress, v, 1, MAX_LIMIT); } },
	Key{ "limits", "handshakes_per_ip",
	     [](ServerSettings& s, const std::string& v)
	     { return number(s.handshakes_per_ip, v, 1, MAX_LIMIT); } },
	Key{ "limits", "lease_minutes",
	     [](ServerSettings& s, const std::string& v)
	     { return number(s.lease_minutes, v, 0, MAX_LEASE_MINUTES); } },
	Key{ "limits", "udp_rate_mbit",
	     [](ServerSettings& s, const std::string& v)
	     { return number(s.udp_rate_mbit, v, 0, UdpPacer::MAX_RATE_MBIT); } },
	Key{ "logging", "level",
	     [](ServerSettings& s, const std::string& v)
	     {
		     const auto level = parse_log_level(v);

		     s.log_level = level.value_or(s.log_level);
		     return level.has_value();
	     } },
	Key{ "logging", "file",
	     [](ServerSettings& s, const std::string& v)
	     {
		     s.log_file = v;
		     return true;
	     } },
	Key{ "paths", "host_key",
	     [](ServerSettings& s, const std::string& v) { return path(s.host_key, v); } },
	Key{ "paths", "authorized_clients",
	     [](ServerSettings& s, const std::string& v) { return path(s.authorized_clients, v); } },
	Key{ "paths", "users_dir",
	     [](ServerSettings& s, const std::string& v) { return path(s.users_dir, v); } },
	Key{ "paths", "admin_socket",
	     [](ServerSettings& s, const std::string& v) { return path(s.admin_socket, v); } },
	Key{ "paths", "state_file",
	     [](ServerSettings& s, const std::string& v) { return path(s.state_file, v); } },
	Key{ "process", "user",
	     [](ServerSettings& s, const std::string& v) { return path(s.user, v); } },
};

Err fail(FileError& error, std::size_t line, std::string reason)
{
	error = { line, std::move(reason) };
	return Err::protocol;
}

} // namespace

std::uint32_t default_workers() noexcept
{
	return std::clamp(std::thread::hardware_concurrency(), 1U, DEFAULT_MAX_WORKERS);
}

Err parse_server_settings(std::string_view text, ServerSettings& out, FileError& error)
{
	ini::Document document;
	ServerSettings settings;
	std::size_t line = 0;
	bool has_public_address = false;

	if (Err::ok != document.parse(text, &line))
	{
		return fail(error, line, "syntax error or duplicate key");
	}
	for (const ini::Entry& entry : document.entries())
	{
		const auto* const key = std::ranges::find_if(
		    KEYS, [&entry](const Key& k) { return entry.section == k.section && entry.key == k.name; });

		if (KEYS.end() == key)
		{
			return fail(error, entry.line, "unknown key " + entry.section + "." + entry.key);
		}
		if (!key->set(settings, entry.value))
		{
			return fail(error, entry.line, "bad value for " + entry.section + "." + entry.key);
		}
		has_public_address = has_public_address || "public_address" == entry.key;
	}
	if (!has_public_address)
	{
		return fail(error, 0, "server.public_address is required");
	}
	out = std::move(settings);
	return Err::ok;
}

Err load_server_settings(const std::string& path, ServerSettings& out, FileError& error)
{
	std::string text;

	if (Err::ok != file::read(path, ini::MAX_FILE_SIZE, text))
	{
		error = { 0, "can't read " + path };
		return Err::io;
	}
	return parse_server_settings(text, out, error);
}

} // namespace vpn::server
