/**
 * @file values.hpp
 * @brief Parsers for config values that the client and the server share.
 */
#ifndef VPN_VALUES_HPP
#define VPN_VALUES_HPP

#include "vpn/tun_config.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::values
{

/**
 * @brief Parses a decimal number.
 * @param text Digits only, without a sign or spaces.
 * @param min Smallest allowed value.
 * @param max Largest allowed value.
 * @return The number, or nullopt.
 */
std::optional<std::uint32_t> parse_number(std::string_view text, std::uint32_t min,
                                          std::uint32_t max) noexcept;

/**
 * @brief Parses an IPv4 address.
 * @param text Dotted quad.
 * @return The address, or nullopt.
 */
std::optional<TunConfig::Ip4> parse_ip4(std::string_view text);

/**
 * @brief Parses a comma-separated list of IPv4 addresses.
 * @param text The list. Blanks around the addresses are ignored. Empty text is an empty list.
 * @param max Largest allowed number of addresses.
 * @return The addresses, or nullopt.
 */
std::optional<std::vector<TunConfig::Ip4>> parse_ip4_list(std::string_view text, std::size_t max);

/**
 * @brief Formats an IPv4 address.
 * @param ip Address.
 * @return Dotted quad.
 */
std::string to_text(const TunConfig::Ip4& ip);

} // namespace vpn::values

#endif // VPN_VALUES_HPP
