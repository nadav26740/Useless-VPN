#include "vpn/client/killswitch.hpp"

#include "vpn/os/nft.hpp"
#include "vpn/values.hpp"

#include <format>

namespace vpn::client
{

std::string kill_switch_commands(const KillSwitchRules& rules)
{
	const std::string server = values::to_text(rules.server_ip);

	// "add" first, so that "delete" never fails: the old table goes in the same transaction.
	return std::format("add table inet {0}\n"
	                   "delete table inet {0}\n"
	                   "table inet {0} {{\n"
	                   "  chain output {{\n"
	                   "    type filter hook output priority 0; policy drop;\n"
	                   "    oifname \"lo\" accept\n"
	                   "    oifname \"{1}\" accept\n"
	                   "    ip daddr {2} tcp dport {3} accept\n"
	                   "    ip daddr {2} udp dport {4} accept\n"
	                   "  }}\n"
	                   "}}\n",
	                   KILL_SWITCH_TABLE, rules.tun_name, server, rules.tcp_port, rules.udp_port);
}

Err NftKillSwitch::enable(const KillSwitchRules& rules, std::string& error)
{
	return os::nft::run(kill_switch_commands(rules), error);
}

Err NftKillSwitch::disable(std::string& error)
{
	return os::nft::delete_table(std::string(KILL_SWITCH_TABLE), error);
}

} // namespace vpn::client
