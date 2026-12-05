/**
 * @file fuzz_ip_routing.cpp
 * @brief The IP header checks of the server's data path: the anti-spoof source check on packets
 *        from clients, and the destination lookup on packets for them
 *        (SRD/docs/09-server-architecture.md §5).
 */
#include "fuzz_util.hpp"
#include "vpn/server/address_pool.hpp"
#include "vpn/server/client_receiver.hpp"
#include "vpn/server/tun_router.hpp"

using namespace vpn;

namespace
{

constexpr TunConfig::Ip4 SUBNET{ 10, 8, 0, 0 };
constexpr std::array<std::uint8_t, 16> SUBNET6{ 0xFD, 0, 0, 8 };

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);
	const std::uint8_t slot = input.byte();
	const std::span<const std::uint8_t> packet = input.rest();
	const server::VpnNetwork network{ SUBNET, SUBNET6 };
	server::DataSession session;

	session.tun_ip = server::client_ip(SUBNET, slot);
	session.tun_ip6 = server::client_ip6(SUBNET6, slot);

	const bool own = server::source_is_own(packet, session);
	const std::optional<std::uint8_t> destination = server::destination_slot(packet, network);

	if (own)
	{
		FUZZ_CHECK(!packet.empty());
		FUZZ_CHECK(4 == (packet[0] >> 4U) || 6 == (packet[0] >> 4U));
	}
	if (destination.has_value())
	{
		// The server's own address (.1) is never a client.
		FUZZ_CHECK(1 != *destination);
		FUZZ_CHECK(4 == (packet[0] >> 4U) || 6 == (packet[0] >> 4U));
	}
	return 0;
}
