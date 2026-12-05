/**
 * @file nat_table.hpp
 * @brief The server's NAT and forward table (SRD/docs/11-server-os-integration.md §2).
 */
#ifndef VPN_SERVER_NAT_TABLE_HPP
#define VPN_SERVER_NAT_TABLE_HPP

#include "vpn/error.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

inline constexpr std::string_view NAT_TABLE = "useless_vpn_nat";

/** What the table connects. */
struct NatRules
{
	std::string tun_name;
	std::string egress;
	TunConfig::Ip4 subnet{};                               /**< The /24. */
	std::optional<std::array<std::uint8_t, 16>> subnet6; /**< The /64, when IPv6 is on. */
};

/**
 * @brief Checks an interface name the way Linux does: 1 to 15 characters, no '/', no blank and
 *        nothing that nft would read as syntax.
 * @param name Interface name.
 * @return Whether it's safe to use.
 */
[[nodiscard]] bool valid_interface_name(std::string_view name) noexcept;

/**
 * @brief The nft commands that put the table in place, replacing an existing one.
 * @param rules What to connect. Both names must pass valid_interface_name().
 * @return Text for one nft transaction.
 */
[[nodiscard]] std::string nat_table_commands(const NatRules& rules);

/** The table. Runs on the main thread. Errors put a readable message in error. */
class INatTable
{
public:
	INatTable() = default;
	virtual ~INatTable() = default;
	INatTable(const INatTable&) = delete;
	INatTable& operator=(const INatTable&) = delete;

	/** @brief Installs the table in one transaction. @return Err::ok or Err::io. */
	virtual Err install(const NatRules& rules, std::string& error) = 0;

	/** @brief Deletes the table. A missing one is fine. @return Err::ok or Err::io. */
	virtual Err remove(std::string& error) = 0;

	/**
	 * @brief Finds other tables' forward chains with policy drop, which win over ours.
	 * @param chains Receives "family table chain" per chain.
	 * @return Err::ok or Err::io.
	 */
	virtual Err find_forward_drops(std::vector<std::string>& chains, std::string& error) = 0;
};

/** The table through libnftables. */
class NftNatTable final : public INatTable
{
public:
	NftNatTable() = default;

	Err install(const NatRules& rules, std::string& error) override;
	Err remove(std::string& error) override;
	Err find_forward_drops(std::vector<std::string>& chains, std::string& error) override;
};

} // namespace vpn::server

#endif // VPN_SERVER_NAT_TABLE_HPP
