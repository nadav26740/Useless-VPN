/**
 * @file nft.hpp
 * @brief Firewall rules through libnftables. Changing or listing them needs CAP_NET_ADMIN.
 */
#ifndef VPN_OS_NFT_HPP
#define VPN_OS_NFT_HPP

#include "vpn/error.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace vpn::os::nft
{

/**
 * @brief Runs nft commands in one transaction: either all of them take effect, or none.
 * @param commands Text in the syntax of "nft -f".
 * @param error Receives nft's error text on failure.
 * @return Err::ok or Err::io.
 */
Err run(const std::string& commands, std::string& error);

/**
 * @brief Deletes a table of family inet with everything in it. A missing table is fine.
 * @param name Table name.
 * @param error Receives nft's error text on failure.
 * @return Err::ok or Err::io.
 */
Err delete_table(const std::string& name, std::string& error);

/**
 * @brief Finds chains that drop forwarded packets by default, whatever our own rules accept.
 * @param own_table Table of family inet to leave out.
 * @param chains Receives one "family table chain" per chain, e.g. "ip filter FORWARD".
 * @param error Receives nft's error text on failure.
 * @return Err::ok or Err::io.
 */
Err find_forward_drops(std::string_view own_table, std::vector<std::string>& chains,
                       std::string& error);

/**
 * @brief The text part of find_forward_drops().
 * @param listing Output of "nft list chains".
 * @param own_table Table of family inet to leave out.
 * @return One "family table chain" per chain.
 */
std::vector<std::string> parse_forward_drops(const std::string& listing,
                                             std::string_view own_table);

} // namespace vpn::os::nft

#endif // VPN_OS_NFT_HPP
