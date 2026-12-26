#include "vpn/client/settings.hpp"

#include "vpn/values.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace vpn::client
{

namespace
{

constexpr std::uint32_t MAX_PORT = 65535;
constexpr std::uint32_t MIN_REKEY_S = 60;
constexpr std::uint32_t MAX_REKEY_S = 3600;
constexpr std::size_t MAX_GROUP_NAME = 32; /**< The longest group name groupadd accepts. */

std::string port(std::uint16_t& out, std::string_view value)
{
	const auto number = values::parse_number(value, 1, MAX_PORT);

	if (!number)
	{
		return "must be a port, 1 to 65535";
	}
	out = static_cast<std::uint16_t>(*number);
	return {};
}

std::string boolean(bool& out, std::string_view value)
{
	const auto parsed = ini::parse_bool(value);

	if (!parsed)
	{
		return "must be true or false";
	}
	out = *parsed;
	return {};
}

/** @brief A path must be absolute: the client runs from /. */
std::string path(std::string& out, std::string_view value, bool may_be_empty)
{
	if (!(value.starts_with('/') || (may_be_empty && value.empty())))
	{
		return may_be_empty ? "must be empty or an absolute path" : "must be an absolute path";
	}
	out = value;
	return {};
}

/** @brief A group name: empty, or the portable characters of POSIX names, not starting with '-'. */
std::string group_name(std::string& out, std::string_view value)
{
	const auto portable = [](char c)
	{
		return ('a' <= c && 'z' >= c) || ('A' <= c && 'Z' >= c) || ('0' <= c && '9' >= c) ||
		       '_' == c || '-' == c || '.' == c;
	};

	if (!value.empty() && (MAX_GROUP_NAME < value.size() || value.starts_with('-') ||
	                       !std::ranges::all_of(value, portable)))
	{
		return "must be empty or a group name";
	}
	out = value;
	return {};
}

std::string bool_text(bool value)
{
	return value ? "true" : "false";
}

std::string ip_list_text(const std::vector<TunConfig::Ip4>& list)
{
	std::string text;

	for (const TunConfig::Ip4& ip : list)
	{
		text += (text.empty() ? "" : ", ") + values::to_text(ip);
	}
	return text;
}

const std::array DESCRIPTORS{
	SettingDescriptor{
	    "server", "ip", true, false, false,
	    [](Settings& s, std::string_view v) -> std::string
	    {
		    const auto ip = values::parse_ip4(v);

		    if (!ip)
		    {
			    return "must be an IPv4 address";
		    }
		    s.server_ip = *ip;
		    return {};
	    },
	    [](const Settings& s) { return values::to_text(s.server_ip); } },
	SettingDescriptor{ "server", "tcp_port", false, false, false,
	                   [](Settings& s, std::string_view v) { return port(s.tcp_port, v); },
	                   [](const Settings& s) { return std::to_string(s.tcp_port); } },
	SettingDescriptor{ "server", "udp_port", false, false, false,
	                   [](Settings& s, std::string_view v) { return port(s.udp_port, v); },
	                   [](const Settings& s) { return std::to_string(s.udp_port); } },
	SettingDescriptor{ "tunnel", "udp_enabled", false, true, true,
	                   [](Settings& s, std::string_view v) { return boolean(s.udp_enabled, v); },
	                   [](const Settings& s) { return bool_text(s.udp_enabled); } },
	SettingDescriptor{
	    "tunnel", "dns_servers", false, true, false,
	    [](Settings& s, std::string_view v) -> std::string
	    {
		    auto list = values::parse_ip4_list(v, TunConfig::MAX_DNS);

		    if (!list)
		    {
			    return "must be up to 3 IPv4 addresses, separated by commas";
		    }
		    s.dns_servers = std::move(*list);
		    return {};
	    },
	    [](const Settings& s) { return ip_list_text(s.dns_servers); } },
	SettingDescriptor{ "tunnel", "kill_switch", false, true, false,
	                   [](Settings& s, std::string_view v) { return boolean(s.kill_switch, v); },
	                   [](const Settings& s) { return bool_text(s.kill_switch); } },
	SettingDescriptor{ "tunnel", "tun_offload", false, false, false,
	                   [](Settings& s, std::string_view v) { return boolean(s.tun_offload, v); },
	                   [](const Settings& s) { return bool_text(s.tun_offload); } },
	SettingDescriptor{ "tunnel", "udp_offload", false, false, false,
	                   [](Settings& s, std::string_view v) { return boolean(s.udp_offload, v); },
	                   [](const Settings& s) { return bool_text(s.udp_offload); } },
	SettingDescriptor{
	    "tunnel", "ack_spacing", false, false, false,
	    [](Settings& s, std::string_view v) -> std::string
	    {
		    for (const AckSpacing mode : { AckSpacing::automatic, AckSpacing::on, AckSpacing::off })
		    {
			    if (to_string(mode) == v)
			    {
				    s.ack_spacing = mode;
				    return {};
			    }
		    }
		    return "must be auto, on or off";
	    },
	    [](const Settings& s) { return std::string(to_string(s.ack_spacing)); } },
	SettingDescriptor{ "tunnel", "udp_silent_drop", false, true, false,
	                   [](Settings& s, std::string_view v)
	                   { return boolean(s.udp_silent_drop, v); },
	                   [](const Settings& s) { return bool_text(s.udp_silent_drop); } },
	SettingDescriptor{
	    "tunnel", "rekey_interval_s", false, true, false,
	    [](Settings& s, std::string_view v) -> std::string
	    {
		    const auto seconds = values::parse_number(v, MIN_REKEY_S, MAX_REKEY_S);

		    if (!seconds)
		    {
			    return "must be 60 to 3600 seconds";
		    }
		    s.rekey_interval_s = *seconds;
		    return {};
	    },
	    [](const Settings& s) { return std::to_string(s.rekey_interval_s); } },
	SettingDescriptor{
	    "tunnel", "post_quantum", false, false, false,
	    [](Settings& s, std::string_view v) -> std::string
	    {
		    const auto mode = parse_post_quantum(v);

		    if (!mode)
		    {
			    return "must be optional, required or off";
		    }
		    s.post_quantum = *mode;
		    return {};
	    },
	    [](const Settings& s) { return std::string(to_string(s.post_quantum)); } },
	SettingDescriptor{
	    "logging", "level", false, true, false,
	    [](Settings& s, std::string_view v) -> std::string
	    {
		    const auto level = parse_log_level(v);

		    if (!level)
		    {
			    return "must be error, warn, info or debug";
		    }
		    s.log_level = *level;
		    return {};
	    },
	    [](const Settings& s) { return std::string(to_string(s.log_level)); } },
	// Not runtime-mutable: the client opens it as root, and the control socket may be open to a
	// group (paths.control_socket_group), whose members must not choose a file for root to write.
	SettingDescriptor{ "logging", "file", false, false, false,
	                   [](Settings& s, std::string_view v) { return path(s.log_file, v, true); },
	                   [](const Settings& s) { return s.log_file; } },
	SettingDescriptor{ "paths", "client_key", false, false, false,
	                   [](Settings& s, std::string_view v) { return path(s.client_key, v, false); },
	                   [](const Settings& s) { return s.client_key; } },
	SettingDescriptor{ "paths", "known_hosts", false, false, false,
	                   [](Settings& s, std::string_view v)
	                   { return path(s.known_hosts, v, false); },
	                   [](const Settings& s) { return s.known_hosts; } },
	SettingDescriptor{ "paths", "control_socket", false, false, false,
	                   [](Settings& s, std::string_view v)
	                   { return path(s.control_socket, v, false); },
	                   [](const Settings& s) { return s.control_socket; } },
	SettingDescriptor{ "paths", "control_socket_group", false, false, false,
	                   [](Settings& s, std::string_view v)
	                   { return group_name(s.control_socket_group, v); },
	                   [](const Settings& s) { return s.control_socket_group; } },
	SettingDescriptor{ "paths", "state_file", false, false, false,
	                   [](Settings& s, std::string_view v) { return path(s.state_file, v, false); },
	                   [](const Settings& s) { return s.state_file; } },
};

Err fail(FileError& error, std::size_t line, std::string reason)
{
	error = { line, std::move(reason) };
	return Err::protocol;
}

} // namespace

std::string SettingDescriptor::name() const
{
	std::string text(section);

	return (text += '.') += key;
}

std::string_view to_string(AckSpacing mode) noexcept
{
	switch (mode)
	{
	case AckSpacing::automatic:
		return "auto";
	case AckSpacing::on:
		return "on";
	case AckSpacing::off:
		break;
	}
	return "off";
}

std::span<const SettingDescriptor> setting_descriptors() noexcept
{
	return DESCRIPTORS;
}

const SettingDescriptor* find_setting(std::string_view name) noexcept
{
	const std::size_t dot = name.find('.');

	if (std::string_view::npos == dot)
	{
		return nullptr;
	}
	const std::string_view section = name.substr(0, dot);
	const std::string_view key = name.substr(dot + 1);
	const auto* const found = std::ranges::find_if(
	    DESCRIPTORS, [&](const SettingDescriptor& d) { return section == d.section && key == d.key; });

	return (DESCRIPTORS.end() == found) ? nullptr : found;
}

Err read_settings(const ini::Document& document, Settings& out, FileError& error)
{
	Settings settings;
	std::array<bool, DESCRIPTORS.size()> seen{};

	for (const ini::Entry& entry : document.entries())
	{
		const SettingDescriptor* const descriptor = find_setting(entry.section + "." + entry.key);

		if (nullptr == descriptor)
		{
			return fail(error, entry.line, "unknown key " + entry.section + "." + entry.key);
		}
		if (std::string reason = descriptor->parse(settings, entry.value); !reason.empty())
		{
			return fail(error, entry.line, descriptor->name() + " " + reason);
		}
		seen[static_cast<std::size_t>(descriptor - DESCRIPTORS.data())] = true;
	}
	for (std::size_t i = 0; DESCRIPTORS.size() > i; ++i)
	{
		if (DESCRIPTORS[i].required && !seen[i])
		{
			return fail(error, 0, DESCRIPTORS[i].name() + " is required");
		}
	}
	out = std::move(settings);
	return Err::ok;
}

FileConfigStore::FileConfigStore(std::string path) : path_(std::move(path))
{
}

Err FileConfigStore::load(ini::Document& document, std::size_t& error_line)
{
	return document.load(path_, &error_line);
}

Err FileConfigStore::save(const ini::Document& document)
{
	return document.save(path_);
}

const std::string& FileConfigStore::path() const noexcept
{
	return path_;
}

SettingsManager::SettingsManager(IConfigStore& store) : store_(store)
{
}

Err SettingsManager::load(FileError& error)
{
	ini::Document document;
	Settings settings;
	std::size_t line = 0;

	if (const Err err = store_.load(document, line); Err::ok != err)
	{
		error = { line, (Err::io == err) ? "can't read the config" : "syntax error or duplicate key" };
		return (Err::io == err) ? Err::io : Err::protocol;
	}
	if (const Err err = read_settings(document, settings, error); Err::ok != err)
	{
		return err;
	}
	document_ = std::move(document);
	settings_ = std::move(settings);
	return Err::ok;
}

const Settings& SettingsManager::settings() const noexcept
{
	return settings_;
}

Err SettingsManager::get(std::string_view name, std::string& value) const
{
	const SettingDescriptor* const descriptor = find_setting(name);

	if (nullptr == descriptor)
	{
		return Err::invalid;
	}
	value = descriptor->format(settings_);
	return Err::ok;
}

const SettingDescriptor* SettingsManager::check(std::string_view name, std::string_view value,
                                                std::string& reason) const
{
	const SettingDescriptor* const descriptor = find_setting(name);
	Settings changed = settings_;

	if (nullptr == descriptor)
	{
		reason = "unknown key";
		return nullptr;
	}
	if (!descriptor->runtime_mutable)
	{
		reason = descriptor->name() + " can't change while the client runs";
		return nullptr;
	}
	if (reason = descriptor->parse(changed, value); !reason.empty())
	{
		reason.insert(0, descriptor->name() + " ");
		return nullptr;
	}
	if (!ini::valid_value(descriptor->format(changed)))
	{
		reason = descriptor->name() + " can't be saved in the config";
		return nullptr;
	}
	return descriptor;
}

Err SettingsManager::apply(std::string_view name, std::string_view value, std::string& reason)
{
	const SettingDescriptor* const descriptor = check(name, value, reason);

	if (nullptr == descriptor)
	{
		return Err::invalid;
	}
	Settings changed = settings_;
	ini::Document document = document_;

	(void)descriptor->parse(changed, value);
	if (Err::ok != document.set(descriptor->section, descriptor->key, descriptor->format(changed)))
	{
		reason = descriptor->name() + " can't be saved in the config";
		return Err::invalid;
	}
	if (Err::ok != store_.save(document))
	{
		reason = "can't save the config";
		return Err::io;
	}
	document_ = std::move(document);
	settings_ = std::move(changed);
	return Err::ok;
}

} // namespace vpn::client
