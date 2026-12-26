/**
 * @file settings.hpp
 * @brief client.conf and its settings registry (SRD/docs/04-config-and-control.md §1, §2).
 *
 * Each setting has one descriptor. Adding a setting means adding one descriptor, plus its field in
 * Settings.
 */
#ifndef VPN_CLIENT_SETTINGS_HPP
#define VPN_CLIENT_SETTINGS_HPP

#include "vpn/error.hpp"
#include "vpn/file_error.hpp"
#include "vpn/ini.hpp"
#include "vpn/key_exchange.hpp"
#include "vpn/log.hpp"
#include "vpn/tun_config.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::client
{

/** Whether TCP acknowledgements are spread over time in the UDP tunnel (vpn/client/ack_spacer.hpp). */
enum class AckSpacing : std::uint8_t
{
	automatic, /**< `auto`: only when the way to the server is Wi-Fi. */
	on,
	off
};

/** @return `auto`, `on` or `off`. */
[[nodiscard]] std::string_view to_string(AckSpacing mode) noexcept;

/** Every client.conf setting, with its default. */
struct Settings
{
	TunConfig::Ip4 server_ip{};
	std::uint16_t tcp_port = 443;
	std::uint16_t udp_port = 52550;
	bool udp_enabled = true;
	std::vector<TunConfig::Ip4> dns_servers; /**< Empty: use what the server pushes. */
	bool kill_switch = false;
	bool udp_silent_drop = true;
	bool tun_offload = true; /**< TCP and UDP offloads on tun0 (vpn/offload.hpp), if the kernel has them. */
	bool udp_offload = true; /**< UDP GSO and GRO on the UDP socket (vpn/os/udp_io.hpp), likewise. */
	AckSpacing ack_spacing = AckSpacing::automatic;
	std::uint32_t rekey_interval_s = 300;
	PostQuantum post_quantum = PostQuantum::optional; /**< Of the TLS key exchange. */
	LogLevel log_level = LogLevel::info;
	std::string log_file; /**< Empty: stderr. */
	std::string client_key = "/etc/vpnclient/client_key";
	std::string known_hosts = "/etc/vpnclient/known_hosts";
	std::string control_socket = "/run/vpnclient/control.sock";
	std::string control_socket_group; /**< Empty: the socket is root-only (0600). Else 0660 for this group. */
	std::string state_file = "/var/lib/vpnclient/state";
};

/** Describes one setting. */
struct SettingDescriptor
{
	std::string_view section;
	std::string_view key;
	bool required;        /**< The file must have it. */
	bool runtime_mutable; /**< `set` may change it while the client runs. */
	bool needs_server;    /**< Changing it needs the server's agreement. */

	/**
	 * Parses a value into the settings.
	 * @return An empty string, or why the value is refused. Then the settings are unchanged.
	 */
	std::string (*parse)(Settings& settings, std::string_view value);

	/** Formats the setting's value as it is saved: booleans as true or false. */
	std::string (*format)(const Settings& settings);

	/** @return `section.key`. */
	[[nodiscard]] std::string name() const;
};

/** @return Every setting, in file order. */
[[nodiscard]] std::span<const SettingDescriptor> setting_descriptors() noexcept;

/**
 * @brief Finds a setting.
 * @param name `section.key`.
 * @return The descriptor, or nullptr for an unknown name.
 */
[[nodiscard]] const SettingDescriptor* find_setting(std::string_view name) noexcept;

/**
 * @brief Reads settings from a parsed config.
 * @param document The config.
 * @param out Receives the settings. Unchanged on failure.
 * @param error Receives the line and the reason on failure. Line 0 for a missing key.
 * @return Err::ok, or Err::protocol for an unknown key, a bad value or a missing required key.
 */
Err read_settings(const ini::Document& document, Settings& out, FileError& error);

/** Where the config lives. The main thread uses it, so it needn't be thread-safe. */
class IConfigStore
{
public:
	IConfigStore() = default;
	virtual ~IConfigStore() = default;
	IConfigStore(const IConfigStore&) = delete;
	IConfigStore& operator=(const IConfigStore&) = delete;

	/**
	 * @brief Reads the config.
	 * @param document Receives it.
	 * @param error_line Receives the line of a syntax error.
	 * @return Err::ok, Err::io when it can't be read, or Err::protocol for a syntax error.
	 */
	virtual Err load(ini::Document& document, std::size_t& error_line) = 0;

	/**
	 * @brief Replaces the config in one step.
	 * @param document The new config.
	 * @return Err::ok, or Err::io. Then the old config is unchanged.
	 */
	virtual Err save(const ini::Document& document) = 0;
};

/** The config in a file. */
class FileConfigStore final : public IConfigStore
{
public:
	/** @param path The config file. */
	explicit FileConfigStore(std::string path);

	Err load(ini::Document& document, std::size_t& error_line) override;
	Err save(const ini::Document& document) override;

	/** @return The config file. */
	[[nodiscard]] const std::string& path() const noexcept;

private:
	std::string path_;
};

/** The client's settings and the config they come from. Runs on the main thread. */
class SettingsManager
{
public:
	/** @param store Where the config lives. Must outlive the manager. */
	explicit SettingsManager(IConfigStore& store);

	/**
	 * @brief Loads the config. On failure the settings in use don't change.
	 * @param error Receives the line and the reason on failure.
	 * @return Err::ok, Err::io when the config can't be read, or Err::protocol when it's invalid.
	 */
	Err load(FileError& error);

	/** @return The settings in use. */
	[[nodiscard]] const Settings& settings() const noexcept;

	/**
	 * @brief Reads a setting, as `get` shows it.
	 * @param name `section.key`.
	 * @param value Receives the value.
	 * @return Err::ok, or Err::invalid for an unknown setting.
	 */
	Err get(std::string_view name, std::string& value) const;

	/**
	 * @brief Checks a change without making it: the setting must exist and be runtime-mutable,
	 *        and the value must be valid.
	 * @param name `section.key`.
	 * @param value New value.
	 * @param reason Receives why it's refused.
	 * @return The setting's descriptor, or nullptr when the change is refused.
	 */
	const SettingDescriptor* check(std::string_view name, std::string_view value,
	                               std::string& reason) const;

	/**
	 * @brief Changes a setting and saves the config. For a setting that needs the server, call this
	 *        only after the server agreed.
	 * @param name `section.key`.
	 * @param value New value.
	 * @param reason Receives why it failed.
	 * @return Err::ok; Err::invalid when check() refuses it; Err::io when saving fails. On failure
	 *         nothing changes.
	 */
	Err apply(std::string_view name, std::string_view value, std::string& reason);

private:
	IConfigStore& store_;
	ini::Document document_;
	Settings settings_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_SETTINGS_HPP
