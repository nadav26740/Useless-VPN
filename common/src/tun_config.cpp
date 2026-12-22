#include "vpn/tun_config.hpp"

#include "vpn/bytes.hpp"

#include <algorithm>
#include <utility>

namespace vpn
{

namespace
{

constexpr unsigned FEATURE_IP6 = 0x01;
constexpr unsigned FEATURE_DNS = 0x02;
constexpr std::size_t FIXED_SIZE = 12; // everything up to and including the feature bits
constexpr std::size_t IP6_SIZE = 17;
constexpr std::size_t IP4_SIZE = 4;

} // namespace

bool is_valid(const TunConfig& config) noexcept
{
	return TunConfig::PREFIX_LEN == config.prefix_len && proto::MIN_MTU <= config.mtu &&
	       proto::MAX_MTU >= config.mtu && TunConfig::MAX_DNS >= config.dns.size() &&
	       (!config.tun_ip6 ||
	        (1 <= config.tun_ip6->prefix_len && 128 >= config.tun_ip6->prefix_len));
}

Err encode(const TunConfig& config, std::vector<std::uint8_t>& out)
{
	std::array<std::uint8_t, FIXED_SIZE> fixed{};

	if (!is_valid(config))
	{
		return Err::invalid;
	}
	std::ranges::copy(config.tun_ip, fixed.begin());
	fixed[4] = config.prefix_len;
	bytes::put(&fixed[5], config.session_id);
	bytes::put(&fixed[9], config.mtu);
	fixed[11] = static_cast<std::uint8_t>((config.tun_ip6 ? FEATURE_IP6 : 0U) |
	                                      (config.dns.empty() ? 0U : FEATURE_DNS));
	out.insert(out.end(), fixed.begin(), fixed.end());
	if (config.tun_ip6)
	{
		out.insert(out.end(), config.tun_ip6->ip.begin(), config.tun_ip6->ip.end());
		out.push_back(config.tun_ip6->prefix_len);
	}
	if (!config.dns.empty())
	{
		out.push_back(static_cast<std::uint8_t>(config.dns.size()));
		for (const TunConfig::Ip4& server : config.dns)
		{
			out.insert(out.end(), server.begin(), server.end());
		}
	}
	return Err::ok;
}

Err decode(std::span<const std::uint8_t> in, TunConfig& out)
{
	if (FIXED_SIZE > in.size())
	{
		return Err::protocol;
	}
	const unsigned features = in[11];
	TunConfig config;

	std::ranges::copy(in.first(IP4_SIZE), config.tun_ip.begin());
	config.prefix_len = in[4];
	config.session_id = bytes::get<std::uint32_t>(&in[5]);
	config.mtu = bytes::get<std::uint16_t>(&in[9]);
	in = in.subspan(FIXED_SIZE);
	if (0 != (features & ~(FEATURE_IP6 | FEATURE_DNS)))
	{
		return Err::protocol;
	}
	if (0 != (features & FEATURE_IP6))
	{
		if (IP6_SIZE > in.size())
		{
			return Err::protocol;
		}
		TunIp6& address = config.tun_ip6.emplace();

		std::ranges::copy(in.first(IP6_SIZE - 1), address.ip.begin());
		address.prefix_len = in[IP6_SIZE - 1];
		in = in.subspan(IP6_SIZE);
	}
	if (0 != (features & FEATURE_DNS))
	{
		if (in.empty() || 0 == in[0] || 1 + in[0] * IP4_SIZE != in.size())
		{
			return Err::protocol;
		}
		config.dns.resize(in[0]);
		in = in.subspan(1);
		for (TunConfig::Ip4& server : config.dns)
		{
			std::ranges::copy(in.first(IP4_SIZE), server.begin());
			in = in.subspan(IP4_SIZE);
		}
	}
	if (!in.empty() || !is_valid(config))
	{
		return Err::protocol;
	}
	out = std::move(config);
	return Err::ok;
}

} // namespace vpn
