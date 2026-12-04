#include "vpn/server/address_pool.hpp"

namespace vpn::server
{

TunConfig::Ip4 client_ip(TunConfig::Ip4 subnet, std::uint8_t slot) noexcept
{
	subnet.back() = slot;
	return subnet;
}

TunIp6 client_ip6(const std::array<std::uint8_t, 16>& subnet6, std::uint8_t slot) noexcept
{
	TunIp6 address{ .ip = subnet6, .prefix_len = 64 };

	address.ip.back() = slot;
	return address;
}

AddressPool::AddressPool(std::uint64_t lease_ms) noexcept : lease_ms_(lease_ms)
{
}

void AddressPool::set_pins(std::span<const AuthorizedClient> clients) noexcept
{
	for (Entry& entry : entries_)
	{
		entry.pinned_to.reset();
	}
	for (const AuthorizedClient& client : clients)
	{
		if (client.pinned_ip)
		{
			entries_[client.pinned_ip->back()].pinned_to = client.key;
		}
	}
}

/** @brief Takes the lowest unused slot that meets the condition. */
template <class Condition>
std::optional<std::uint8_t> AddressPool::take(const crypto::PublicKey& key,
                                              Condition condition) noexcept
{
	for (std::size_t slot = FIRST_SLOT; LAST_SLOT >= slot; ++slot)
	{
		Entry& entry = entries_[slot];

		if (!entry.used && condition(entry))
		{
			entry.used = true;
			entry.holder = key;
			return static_cast<std::uint8_t>(slot);
		}
	}
	return std::nullopt;
}

std::optional<std::uint8_t> AddressPool::claim(const crypto::PublicKey& key,
                                               std::uint64_t now_ms) noexcept
{
	const auto leased = [now_ms](const Entry& entry) { return now_ms < entry.lease_end_ms; };

	auto slot = take(key, [&](const Entry& entry) { return key == entry.pinned_to; });
	if (!slot)
	{
		slot = take(key,
		            [&](const Entry& entry)
		            { return !entry.pinned_to && leased(entry) && key == entry.holder; });
	}
	if (!slot)
	{
		slot = take(key, [&](const Entry& entry) { return !entry.pinned_to && !leased(entry); });
	}
	return slot;
}

void AddressPool::release(std::uint8_t slot, std::uint64_t now_ms) noexcept
{
	Entry& entry = entries_[slot];

	if (entry.used)
	{
		entry.used = false;
		entry.lease_end_ms = now_ms + lease_ms_;
	}
}

} // namespace vpn::server
