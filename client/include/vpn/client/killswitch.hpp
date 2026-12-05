/**
 * @file killswitch.hpp
 * @brief The kill switch: an nftables table that lets traffic out only through tun0 and to the
 *        server (SRD/docs/05-os-integration.md §3).
 */
#ifndef VPN_CLIENT_KILLSWITCH_HPP
#define VPN_CLIENT_KILLSWITCH_HPP

#include "vpn/error.hpp"
#include "vpn/tun_config.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace vpn::client
{

inline constexpr std::string_view KILL_SWITCH_TABLE = "vpnclient_killswitch";

/** What the kill switch lets through, besides lo. */
struct KillSwitchRules
{
	std::string tun_name;
	TunConfig::Ip4 server_ip{};
	std::uint16_t tcp_port = 0;
	std::uint16_t udp_port = 0;
};

/**
 * @brief The nft commands that put the table in place. They replace an existing table, so enabling
 *        twice leaves one copy of the rules.
 * @param rules What to let through.
 * @return Text for one nft transaction.
 */
[[nodiscard]] std::string kill_switch_commands(const KillSwitchRules& rules);

/** The kill switch. Runs on the main thread. Errors put a readable message in error. */
class IKillSwitch
{
public:
	IKillSwitch() = default;
	virtual ~IKillSwitch() = default;
	IKillSwitch(const IKillSwitch&) = delete;
	IKillSwitch& operator=(const IKillSwitch&) = delete;

	/**
	 * @brief Blocks everything else, in one step.
	 * @return Err::ok or Err::io.
	 */
	virtual Err enable(const KillSwitchRules& rules, std::string& error) = 0;

	/**
	 * @brief Removes the table. Removing a missing table succeeds.
	 * @return Err::ok or Err::io.
	 */
	virtual Err disable(std::string& error) = 0;
};

/** The kill switch through libnftables. */
class NftKillSwitch final : public IKillSwitch
{
public:
	NftKillSwitch() = default;

	Err enable(const KillSwitchRules& rules, std::string& error) override;
	Err disable(std::string& error) override;
};

} // namespace vpn::client

#endif // VPN_CLIENT_KILLSWITCH_HPP
