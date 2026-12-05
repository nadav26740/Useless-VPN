#include "vpn/server/nat_table.hpp"

#include "vpn/os/nft.hpp"
#include "vpn/values.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <format>
#include <net/if.h>

namespace vpn::server
{

bool valid_interface_name(std::string_view name) noexcept
{
	return !name.empty() && IF_NAMESIZE > name.size() &&
	       std::ranges::all_of(name,
	                           [](char c)
	                           {
		                           return ('a' <= c && 'z' >= c) || ('A' <= c && 'Z' >= c) ||
		                                  ('0' <= c && '9' >= c) || '_' == c || '-' == c ||
		                                  '.' == c;
	                           });
}

std::string nat_table_commands(const NatRules& rules)
{
	const std::string subnet = values::to_text(rules.subnet) + "/24";
	std::string masquerade6;

	if (rules.subnet6)
	{
		std::array<char, INET6_ADDRSTRLEN> text{};

		(void)::inet_ntop(AF_INET6, rules.subnet6->data(), text.data(), text.size());
		masquerade6 = std::format("    ip6 saddr {}/64 oifname \"{}\" masquerade\n", text.data(),
		                          rules.egress);
	}
	// "add" first, so that "delete" never fails: the old table goes in the same transaction.
	return std::format("add table inet {0}\n"
	                   "delete table inet {0}\n"
	                   "table inet {0} {{\n"
	                   "  chain postrouting {{\n"
	                   "    type nat hook postrouting priority srcnat; policy accept;\n"
	                   "    ip saddr {1} oifname \"{2}\" masquerade\n"
	                   "{3}"
	                   "  }}\n"
	                   "  chain forward {{\n"
	                   "    type filter hook forward priority filter; policy accept;\n"
	                   "    iifname \"{4}\" oifname \"{2}\" accept\n"
	                   "    iifname \"{2}\" oifname \"{4}\" ct state established,related accept\n"
	                   "    iifname \"{2}\" oifname \"{4}\" drop\n"
	                   "  }}\n"
	                   "}}\n",
	                   NAT_TABLE, subnet, rules.egress, masquerade6, rules.tun_name);
}

Err NftNatTable::install(const NatRules& rules, std::string& error)
{
	if (!valid_interface_name(rules.tun_name) || !valid_interface_name(rules.egress))
	{
		error = "bad interface name";
		return Err::invalid;
	}
	return os::nft::run(nat_table_commands(rules), error);
}

Err NftNatTable::remove(std::string& error)
{
	return os::nft::delete_table(std::string(NAT_TABLE), error);
}

Err NftNatTable::find_forward_drops(std::vector<std::string>& chains, std::string& error)
{
	return os::nft::find_forward_drops(NAT_TABLE, chains, error);
}

} // namespace vpn::server
