#include "vpn/values.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <format>

namespace vpn::values
{

namespace
{

constexpr std::string_view BLANKS = " \t";

std::string_view trim(std::string_view text) noexcept
{
	text.remove_prefix(std::min(text.find_first_not_of(BLANKS), text.size()));
	return text.substr(0, text.find_last_not_of(BLANKS) + 1);
}

} // namespace

std::optional<std::uint32_t> parse_number(std::string_view text, std::uint32_t min,
                                          std::uint32_t max) noexcept
{
	const char* const begin = text.data();
	const char* const end = begin + text.size();
	std::uint32_t number = 0;
	const auto [stop, code] = std::from_chars(begin, end, number);

	if (std::errc{} != code || end != stop || min > number || max < number)
	{
		return std::nullopt;
	}
	return number;
}

std::optional<TunConfig::Ip4> parse_ip4(std::string_view text)
{
	TunConfig::Ip4 ip{};

	return (1 == ::inet_pton(AF_INET, std::string(text).c_str(), ip.data())) ? std::optional(ip)
	                                                                         : std::nullopt;
}

std::optional<std::vector<TunConfig::Ip4>> parse_ip4_list(std::string_view text, std::size_t max)
{
	std::vector<TunConfig::Ip4> out;

	if (trim(text).empty())
	{
		return out;
	}
	while (true)
	{
		const std::size_t comma = text.find(',');
		const auto ip = parse_ip4(trim(text.substr(0, comma)));

		if (!ip || max <= out.size())
		{
			return std::nullopt;
		}
		out.push_back(*ip);
		if (std::string_view::npos == comma)
		{
			return out;
		}
		text.remove_prefix(comma + 1);
	}
}

std::string to_text(const TunConfig::Ip4& ip)
{
	return std::format("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
}

} // namespace vpn::values
