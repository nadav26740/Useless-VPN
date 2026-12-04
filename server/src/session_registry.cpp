#include "vpn/server/session_registry.hpp"

#include "vpn/bytes.hpp"

#include <algorithm>
#include <array>

namespace vpn::server
{

void SessionRegistry::HandshakeEnder::operator()(SessionRegistry* registry) const noexcept
{
	const std::lock_guard lock(registry->mutex_);

	--registry->handshakes_;
}

SessionRegistry::SessionRegistry(const RegistryLimits& limits)
    : limits_(limits), pool_(limits.lease_ms), rate_limiter_(limits.handshakes_per_ip)
{
}

SessionRegistry::HandshakeTicket SessionRegistry::begin_handshake(in_addr address,
                                                                  std::uint64_t now_ms)
{
	const std::lock_guard lock(mutex_);

	if (limits_.max_clients <= sessions_.size() ||
	    limits_.handshakes_in_progress <= handshakes_ || !rate_limiter_.allow(address, now_ms))
	{
		return nullptr;
	}
	++handshakes_;
	return HandshakeTicket(this);
}

Err SessionRegistry::claim(const crypto::PublicKey& key, std::uint8_t worker, std::uint64_t now_ms,
                           Claim& out)
{
	std::array<std::uint8_t, sizeof(std::uint16_t)> random{};

	if (Err::ok != crypto::random_bytes(random))
	{
		return Err::crypto;
	}
	const std::lock_guard lock(mutex_);
	const auto [session, is_new] = sessions_.try_emplace(key);
	SessionPlace& place = session->second;
	Claim result;

	if (is_new)
	{
		const std::optional<std::uint8_t> slot =
		    (limits_.max_clients < sessions_.size()) ? std::nullopt : pool_.claim(key, now_ms);

		if (!slot)
		{
			sessions_.erase(session);
			return Err::busy;
		}
		place.slot = *slot;
	}
	else
	{
		result.replaced = place;
	}
	place.worker = worker;
	place.generation = next_generation_++;
	owners_.set(place.slot, worker);
	result.place = place;
	result.session_id =
	    make_session_id(bytes::get<std::uint16_t>(random.data()), worker, place.slot);
	out = result;
	return Err::ok;
}

void SessionRegistry::release(std::uint8_t slot, std::uint64_t generation, std::uint64_t now_ms)
{
	const std::lock_guard lock(mutex_);
	const auto session = std::ranges::find_if(
	    sessions_, [=](const auto& entry)
	    { return slot == entry.second.slot && generation == entry.second.generation; });

	if (sessions_.end() != session)
	{
		owners_.set(slot, NO_WORKER);
		pool_.release(slot, now_ms);
		sessions_.erase(session);
	}
}

std::optional<SessionPlace> SessionRegistry::find(const crypto::PublicKey& key) const
{
	const std::lock_guard lock(mutex_);
	const auto session = sessions_.find(key);

	return (sessions_.end() == session) ? std::nullopt : std::optional(session->second);
}

void SessionRegistry::set_pins(std::span<const AuthorizedClient> clients)
{
	const std::lock_guard lock(mutex_);

	pool_.set_pins(clients);
}

std::size_t SessionRegistry::session_count() const
{
	const std::lock_guard lock(mutex_);

	return sessions_.size();
}

std::size_t SessionRegistry::handshake_count() const
{
	const std::lock_guard lock(mutex_);

	return handshakes_;
}

const SlotOwners& SessionRegistry::owners() const noexcept
{
	return owners_;
}

} // namespace vpn::server
