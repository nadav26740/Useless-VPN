/**
 * @file fuzz_tun_config.cpp
 * @brief The TUN_CONFIG payload decoder (SRD/docs/02-protocol.md §6.1). A payload that decodes
 *        has legal values and encodes back to the same bytes.
 */
#include "fuzz_util.hpp"
#include "vpn/tun_config.hpp"

#include <algorithm>
#include <vector>

using namespace vpn;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	const fuzz::Input input(data, size);
	TunConfig config;

	if (Err::ok != decode(input.rest(), config))
	{
		return 0;
	}
	std::vector<std::uint8_t> encoded;

	FUZZ_CHECK(TunConfig::PREFIX_LEN == config.prefix_len);
	FUZZ_CHECK(proto::MIN_MTU <= config.mtu && proto::MAX_MTU >= config.mtu);
	FUZZ_CHECK(TunConfig::MAX_DNS >= config.dns.size());
	FUZZ_CHECK(Err::ok == encode(config, encoded));
	FUZZ_CHECK(std::ranges::equal(encoded, input.rest()));
	return 0;
}
