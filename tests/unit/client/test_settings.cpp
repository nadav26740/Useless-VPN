#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/atomic_file.hpp"
#include "vpn/bundle.hpp"
#include "vpn/client/settings.hpp"

#include <set>
#include <unistd.h>
#include <string>

using namespace vpn;
using client::Settings;
using client::SettingsManager;

namespace
{

constexpr std::string_view MINIMAL = "[server]\nip = 198.51.100.7\n";

/** A config in memory. */
class MemoryStore final : public client::IConfigStore
{
public:
	explicit MemoryStore(std::string initial) : text(std::move(initial))
	{
	}

	Err load(ini::Document& document, std::size_t& error_line) override
	{
		return readable ? document.parse(text, &error_line) : Err::io;
	}

	Err save(const ini::Document& document) override
	{
		if (!writable)
		{
			return Err::io;
		}
		text = document.text();
		++saves;
		return Err::ok;
	}

	std::string text;
	bool readable = true;
	bool writable = true;
	int saves = 0;
};

Err parse(std::string_view text, Settings& out, FileError& error)
{
	ini::Document document;

	if (Err::ok != document.parse(text))
	{
		return Err::protocol;
	}
	return client::read_settings(document, out, error);
}

/** @brief Expects a config to be refused at a line, for a reason that mentions a word. */
void expect_refused(const std::string& text, std::size_t line, std::string_view word)
{
	Settings settings;
	FileError error;

	EXPECT_EQ(Err::protocol, parse(text, settings, error));
	EXPECT_EQ(line, error.line);
	EXPECT_TRUE(std::string::npos != error.reason.find(word));
}

} // namespace

TEST(the_example_config_is_valid)
{
	std::string text;
	Settings settings;
	FileError error;

	ASSERT_EQ(Err::ok, file::read(VPN_SOURCE_DIR "/config/client.conf.example", 65536, text));
	ASSERT_EQ(Err::ok, parse(text, settings, error));
	ASSERT_TRUE((TunConfig::Ip4{ 203, 0, 113, 10 } == settings.server_ip));
	ASSERT_EQ(443, settings.tcp_port);
	ASSERT_EQ(52550, settings.udp_port);
	ASSERT_TRUE(settings.dns_servers.empty());
	ASSERT_TRUE("/run/vpnclient/control.sock" == settings.control_socket);
}

TEST(a_bundle_config_is_valid)
{
	Settings settings;
	FileError error;

	ASSERT_EQ(Err::ok, parse(bundle::make_client_conf("192.0.2.1", 8443, 4000), settings, error));
	ASSERT_EQ(8443, settings.tcp_port);
	ASSERT_EQ(4000, settings.udp_port);
}

TEST(missing_keys_take_their_defaults)
{
	Settings settings;
	FileError error;
	const Settings defaults;

	ASSERT_EQ(Err::ok, parse(MINIMAL, settings, error));
	ASSERT_EQ(defaults.tcp_port, settings.tcp_port);
	ASSERT_EQ(defaults.rekey_interval_s, settings.rekey_interval_s);
	ASSERT_TRUE(defaults.udp_enabled == settings.udp_enabled);
	ASSERT_TRUE(PostQuantum::optional == settings.post_quantum);
	ASSERT_TRUE(client::AckSpacing::automatic == settings.ack_spacing);
	ASSERT_TRUE(LogLevel::info == settings.log_level);
	ASSERT_TRUE(defaults.state_file == settings.state_file);
	ASSERT_TRUE(settings.control_socket_group.empty());
}

TEST(values_are_parsed)
{
	Settings settings;
	FileError error;

	ASSERT_EQ(Err::ok, parse("[server]\nip = 198.51.100.7\n[tunnel]\nudp_enabled = off\n"
	                         "dns_servers = 1.1.1.1 , 9.9.9.9\nkill_switch = 1\n"
	                         "ack_spacing = on\nrekey_interval_s = 60\npost_quantum = required\n[logging]\nlevel = debug\nfile = /var/log/v\n",
	                         settings, error));
	ASSERT_TRUE(!settings.udp_enabled);
	ASSERT_TRUE(settings.kill_switch);
	ASSERT_EQ(2U, settings.dns_servers.size());
	ASSERT_TRUE((TunConfig::Ip4{ 9, 9, 9, 9 } == settings.dns_servers[1]));
	ASSERT_EQ(60U, settings.rekey_interval_s);
	ASSERT_TRUE(PostQuantum::required == settings.post_quantum);
	ASSERT_TRUE(client::AckSpacing::on == settings.ack_spacing);
	ASSERT_TRUE(LogLevel::debug == settings.log_level);
	ASSERT_TRUE("/var/log/v" == settings.log_file);

	ASSERT_EQ(Err::ok, parse("[server]\nip = 1.2.3.4\n[paths]\ncontrol_socket_group = vpnusers\n",
	                         settings, error));
	ASSERT_TRUE("vpnusers" == settings.control_socket_group);
}

TEST(bad_configs_are_refused)
{
	const std::string head(MINIMAL);

	expect_refused("[tunnel]\nudp_enabled = true\n", 0, "server.ip is required");
	expect_refused(head + "[server2]\nx = 1\n", 4, "unknown key");
	expect_refused(head + "mtu = 1400\n", 3, "unknown key server.mtu");
	expect_refused(head + "tcp_port = 0\n", 3, "server.tcp_port");
	expect_refused(head + "udp_port = 65536\n", 3, "server.udp_port");
	expect_refused("[server]\nip = 1.2.3\n", 2, "server.ip");
	expect_refused(head + "[tunnel]\nrekey_interval_s = 59\n", 4, "60 to 3600");
	expect_refused(head + "[tunnel]\nrekey_interval_s = 3601\n", 4, "60 to 3600");
	expect_refused(head + "[tunnel]\ndns_servers = 1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4\n", 4, "up to 3");
	expect_refused(head + "[tunnel]\nkill_switch = yes\n", 4, "true or false");
	expect_refused(head + "[tunnel]\nack_spacing = true\n", 4, "auto, on or off");
	expect_refused(head + "[tunnel]\npost_quantum = on\n", 4, "optional, required or off");
	expect_refused(head + "[logging]\nlevel = trace\n", 4, "logging.level");
	expect_refused(head + "[logging]\nfile = log.txt\n", 4, "absolute");
	expect_refused(head + "[paths]\nclient_key =\n", 4, "absolute");
	expect_refused(head + "[paths]\ncontrol_socket_group = vpn users\n", 4, "group name");
	expect_refused(head + "[paths]\ncontrol_socket_group = -x\n", 4, "group name");

	Settings settings;
	FileError error;
	ASSERT_EQ(Err::protocol, parse("[server]\nip = 1.2.3.4\nip = 1.2.3.5\n", settings, error));
}

TEST(every_descriptor_is_unique_and_round_trips)
{
	std::set<std::string> names;
	const Settings defaults;

	for (const client::SettingDescriptor& descriptor : client::setting_descriptors())
	{
		Settings copy = defaults;

		ASSERT_TRUE(names.insert(descriptor.name()).second);
		ASSERT_TRUE(&descriptor == client::find_setting(descriptor.name()));
		if (!descriptor.required)
		{
			// The default reads back as itself.
			ASSERT_TRUE(descriptor.parse(copy, descriptor.format(defaults)).empty());
			ASSERT_TRUE(descriptor.format(defaults) == descriptor.format(copy));
		}
		ASSERT_TRUE(!descriptor.needs_server || descriptor.runtime_mutable);
	}
	ASSERT_EQ(19U, names.size());
	ASSERT_TRUE(nullptr == client::find_setting("server"));
	ASSERT_TRUE(nullptr == client::find_setting("server.nope"));
	ASSERT_TRUE(client::find_setting("tunnel.udp_enabled")->needs_server);
	ASSERT_TRUE(!client::find_setting("tunnel.kill_switch")->needs_server);
	ASSERT_TRUE(!client::find_setting("paths.state_file")->runtime_mutable);
	ASSERT_TRUE(!client::find_setting("logging.file")->runtime_mutable); // root opens it
	ASSERT_TRUE(!client::find_setting("tunnel.tun_offload")->runtime_mutable); // tun0 is reopened
	ASSERT_TRUE(!client::find_setting("tunnel.post_quantum")->runtime_mutable); // the next login
	ASSERT_TRUE(!client::find_setting("tunnel.udp_offload")->runtime_mutable); // the socket stays open
}

TEST(the_manager_loads_and_reads_settings)
{
	MemoryStore store(std::string(MINIMAL) + "[tunnel]\ndns_servers = 1.1.1.1,8.8.8.8\n");
	SettingsManager manager(store);
	FileError error;
	std::string value;

	ASSERT_EQ(Err::ok, manager.load(error));
	ASSERT_EQ(Err::ok, manager.get("tunnel.dns_servers", value));
	ASSERT_TRUE("1.1.1.1, 8.8.8.8" == value);
	ASSERT_EQ(Err::ok, manager.get("tunnel.udp_enabled", value));
	ASSERT_TRUE("true" == value);
	ASSERT_EQ(Err::ok, manager.get("server.ip", value));
	ASSERT_TRUE("198.51.100.7" == value);
	ASSERT_EQ(Err::invalid, manager.get("tunnel.mtu", value));
}

TEST(a_failed_load_keeps_the_settings)
{
	MemoryStore store{ std::string(MINIMAL) };
	SettingsManager manager(store);
	FileError error;

	ASSERT_EQ(Err::ok, manager.load(error));
	store.text = "[server]\nip = 1.2.3.4\nbogus = 1\n";
	ASSERT_EQ(Err::protocol, manager.load(error));
	ASSERT_EQ(3U, error.line);
	store.text = "[server\n";
	ASSERT_EQ(Err::protocol, manager.load(error));
	ASSERT_EQ(1U, error.line);
	store.readable = false;
	ASSERT_EQ(Err::io, manager.load(error));
	ASSERT_TRUE((TunConfig::Ip4{ 198, 51, 100, 7 } == manager.settings().server_ip));
}

TEST(changes_are_checked_before_anything_changes)
{
	MemoryStore store{ std::string(MINIMAL) };
	SettingsManager manager(store);
	FileError error;
	std::string reason;

	ASSERT_EQ(Err::ok, manager.load(error));
	ASSERT_TRUE(nullptr == manager.check("tunnel.nope", "1", reason));
	ASSERT_TRUE("unknown key" == reason);
	ASSERT_TRUE(nullptr == manager.check("server.ip", "1.2.3.4", reason));
	ASSERT_TRUE(std::string::npos != reason.find("can't change while the client runs"));
	ASSERT_TRUE(nullptr == manager.check("paths.state_file", "/x", reason));
	ASSERT_TRUE(nullptr == manager.check("tunnel.rekey_interval_s", "10", reason));
	ASSERT_TRUE(std::string::npos != reason.find("60 to 3600"));
	ASSERT_TRUE(nullptr == manager.check("logging.file", "/var/log/vpn.log", reason));
	ASSERT_TRUE(std::string::npos != reason.find("can't change while the client runs"));
	ASSERT_EQ(Err::invalid, manager.apply("tunnel.kill_switch", "maybe", reason));

	const auto* descriptor = manager.check("tunnel.udp_enabled", "off", reason);
	ASSERT_TRUE(nullptr != descriptor && descriptor->needs_server);
	ASSERT_TRUE(manager.settings().udp_enabled); // check() changes nothing
	ASSERT_EQ(0, store.saves);
}

TEST(applied_changes_are_saved_and_keep_the_file)
{
	MemoryStore store("; my config\n[server]\nip = 198.51.100.7   ; home\n\n"
	                  "[tunnel]\nkill_switch = off      ; for now\n");
	SettingsManager manager(store);
	FileError error;
	std::string reason;

	ASSERT_EQ(Err::ok, manager.load(error));
	ASSERT_EQ(Err::ok, manager.apply("tunnel.kill_switch", "on", reason));
	ASSERT_EQ(Err::ok, manager.apply("logging.level", "warn", reason));
	ASSERT_TRUE(manager.settings().kill_switch);
	ASSERT_TRUE(LogLevel::warn == manager.settings().log_level);
	ASSERT_TRUE(std::string::npos != store.text.find("kill_switch = true      ; for now\n"));
	ASSERT_TRUE(std::string::npos != store.text.find("; my config"));
	ASSERT_TRUE(std::string::npos != store.text.find("level = warn"));
	ASSERT_EQ(2, store.saves);

	// The saved text loads back to the same settings.
	SettingsManager again(store);
	ASSERT_EQ(Err::ok, again.load(error));
	ASSERT_TRUE(again.settings().kill_switch);
	ASSERT_TRUE(LogLevel::warn == again.settings().log_level);
}

TEST(a_failed_save_changes_nothing)
{
	MemoryStore store{ std::string(MINIMAL) };
	SettingsManager manager(store);
	FileError error;
	std::string reason;

	ASSERT_EQ(Err::ok, manager.load(error));
	store.writable = false;
	ASSERT_EQ(Err::io, manager.apply("tunnel.kill_switch", "true", reason));
	ASSERT_TRUE(!manager.settings().kill_switch);
	store.writable = true;
	ASSERT_EQ(Err::ok, manager.apply("tunnel.dns_servers", "", reason));
	ASSERT_TRUE(std::string::npos == store.text.find("kill_switch"));
}

TEST(the_file_store_saves_in_place)
{
	const test::TempDir dir;
	const std::string path = dir.file("client.conf");
	client::FileConfigStore store(path);
	SettingsManager manager(store);
	FileError error;
	std::string reason;
	std::string text;

	ASSERT_EQ(Err::ok, file::write(path, "[server]\nip = 10.0.0.1 # x\n", 0640));
	ASSERT_EQ(Err::ok, manager.load(error));
	ASSERT_EQ(Err::ok, manager.apply("tunnel.udp_silent_drop", "false", reason));
	ASSERT_EQ(Err::ok, file::read(path, 4096, text));
	ASSERT_TRUE("[server]\nip = 10.0.0.1 # x\n\n[tunnel]\nudp_silent_drop = false\n" == text);
	ASSERT_EQ(0, ::unlink(path.c_str()));
	ASSERT_EQ(Err::io, manager.load(error));
}
