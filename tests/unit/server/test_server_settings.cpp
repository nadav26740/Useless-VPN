#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/server/server_settings.hpp"

#include <string>

using namespace vpn;
using server::ServerSettings;

namespace
{

/** The test config of SRD/docs/07-test-server.md §2. */
constexpr std::string_view TEST_CONFIG = R"([server]
listen = 10.99.0.1
tcp_port = 4443
udp_port = 45550
public_address = 10.99.0.1
max_clients = 4
workers = 2
[network]
subnet = 10.8.0.0/24
mtu = 1400
ipv6_enabled = true
subnet6 = fd00:8::/64
egress_interface = veth-srv
dns_servers =
allow_client_to_client = false
[limits]
handshakes_in_progress = 16
handshakes_per_ip = 5
lease_minutes = 5
udp_rate_mbit = 0
[logging]
level = debug
file =
[paths]
host_key = /tmp/x/host_key
authorized_clients = /tmp/x/clients/authorized_clients
users_dir = /tmp/x/clients/bundles
admin_socket = /tmp/x/admin.sock
state_file = /tmp/x/server.state
[process]
user = nobody
)";

/** Parses one line, then a valid public_address. The line must be refused. */
void expect_refused(const std::string& section, const std::string& line)
{
	ServerSettings settings;
	FileError error;
	const std::string text = "[" + section + "]\n" + line + "\n" +
	                         ("server" == section ? "" : "[server]\n") +
	                         "public_address = 1.2.3.4\n";

	ASSERT_EQ(Err::protocol, server::parse_server_settings(text, settings, error));
	ASSERT_EQ(2U, error.line);
	ASSERT_TRUE(!error.reason.empty());
}

} // namespace

TEST(the_example_config_is_valid)
{
	ServerSettings settings;
	FileError error;

	ASSERT_EQ(Err::ok, server::load_server_settings(std::string(VPN_SOURCE_DIR) +
	                                                    "/config/server.conf.example",
	                                                settings, error));
	ASSERT_TRUE((TunConfig::Ip4{ 203, 0, 113, 10 } == settings.public_address));
	ASSERT_EQ(443, settings.tcp_port);
	ASSERT_EQ(0U, settings.workers);
	ASSERT_EQ(2U, settings.dns_servers.size());
	ASSERT_EQ(std::string("vpnserver"), settings.user);
}

TEST(the_test_config_is_valid)
{
	ServerSettings settings;
	FileError error;

	ASSERT_EQ(Err::ok, server::parse_server_settings(TEST_CONFIG, settings, error));
	ASSERT_TRUE((TunConfig::Ip4{ 10, 99, 0, 1 } == settings.listen));
	ASSERT_EQ(4443, settings.tcp_port);
	ASSERT_EQ(4U, settings.max_clients);
	ASSERT_EQ(2U, settings.workers);
	ASSERT_EQ(0U, settings.udp_rate_mbit);
	ASSERT_TRUE(settings.ipv6_enabled);
	ASSERT_EQ(0xFD, settings.subnet6[0]);
	ASSERT_EQ(0x08, settings.subnet6[3]);
	ASSERT_TRUE(settings.dns_servers.empty());
	ASSERT_TRUE(LogLevel::debug == settings.log_level);
	ASSERT_EQ(std::string("nobody"), settings.user);
}

TEST(missing_keys_keep_their_defaults)
{
	ServerSettings settings;
	FileError error;

	ASSERT_EQ(Err::ok, server::parse_server_settings("[server]\npublic_address = 1.2.3.4\n",
	                                                 settings, error));
	ASSERT_EQ(52550, settings.udp_port);
	ASSERT_TRUE((TunConfig::Ip4{ 10, 8, 0, 0 } == settings.subnet));
	ASSERT_EQ(5U, settings.lease_minutes);
	ASSERT_EQ(1000U, settings.udp_rate_mbit);
	ASSERT_TRUE(PostQuantum::optional == settings.post_quantum);
	ASSERT_EQ(Err::ok, server::parse_server_settings("[server]\npublic_address = 1.2.3.4\n"
	                                                 "post_quantum = off\n",
	                                                 settings, error));
	ASSERT_TRUE(PostQuantum::off == settings.post_quantum);
	ASSERT_TRUE(1 <= server::default_workers() && 4 >= server::default_workers());
}

TEST(public_address_is_required)
{
	ServerSettings settings;
	FileError error;

	ASSERT_EQ(Err::protocol, server::parse_server_settings("[server]\ntcp_port = 1\n", settings,
	                                                       error));
	ASSERT_EQ(Err::protocol, server::parse_server_settings("", settings, error));
}

TEST(bad_values_are_refused)
{
	expect_refused("network", "subnet = 10.8.0.0/16");
	expect_refused("limits", "udp_rate_mbit = 100001");
	expect_refused("limits", "udp_rate_mbit = -1");
	expect_refused("limits", "udp_rate_mbit =");
	expect_refused("network", "subnet = 10.8.0.5/24");
	expect_refused("network", "subnet = 10.8.0.0");
	expect_refused("network", "subnet6 = fd00:8::/48");
	expect_refused("network", "subnet6 = fd00:8::1/64");
	expect_refused("network", "mtu = 575");
	expect_refused("network", "mtu = 1501");
	expect_refused("network", "dns_servers = 1.1.1.1, 2.2.2.2, 3.3.3.3, 4.4.4.4");
	expect_refused("network", "ipv6_enabled = maybe");
	expect_refused("server", "max_clients = 0");
	expect_refused("server", "max_clients = 254");
	expect_refused("server", "workers = 0");
	expect_refused("server", "workers = 17");
	expect_refused("server", "tcp_port = 65536");
	expect_refused("server", "post_quantum = yes");
	expect_refused("server", "post_quantum =");
	expect_refused("server", "listen = 0.0.0");
	expect_refused("logging", "level = loud");
	expect_refused("paths", "host_key =");
	expect_refused("server", "colour = blue");
	expect_refused("extra", "key = value");
}

TEST(an_unreadable_file_is_reported)
{
	ServerSettings settings;
	FileError error;

	ASSERT_EQ(Err::io, server::load_server_settings("/nonexistent/server.conf", settings, error));
	ASSERT_EQ(0U, error.line);
}
