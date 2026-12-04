#include "vpn/server/rate_limiter.hpp"

#include "vpn/protocol.hpp"

namespace vpn::server
{

namespace
{

constexpr std::uint64_t WINDOW_MS = std::uint64_t{ proto::HANDSHAKE_RATE_WINDOW_S } * 1000;

void drop_old(std::vector<std::uint64_t>& starts, std::uint64_t now_ms)
{
	std::erase_if(starts, [now_ms](std::uint64_t start) { return start + WINDOW_MS <= now_ms; });
}

} // namespace

RateLimiter::RateLimiter(std::uint32_t limit) noexcept : limit_(limit)
{
}

bool RateLimiter::allow(in_addr address, std::uint64_t now_ms)
{
	prune(now_ms);
	Starts& starts = starts_[address.s_addr];

	drop_old(starts, now_ms);
	if (limit_ <= starts.size())
	{
		return false;
	}
	starts.push_back(now_ms);
	return true;
}

std::size_t RateLimiter::size() const noexcept
{
	return starts_.size();
}

/** @brief Forgets addresses without recent handshakes, once per window. */
void RateLimiter::prune(std::uint64_t now_ms)
{
	if (now_ms < next_prune_ms_)
	{
		return;
	}
	next_prune_ms_ = now_ms + WINDOW_MS;
	std::erase_if(starts_,
	              [now_ms](auto& entry)
	              {
		              drop_old(entry.second, now_ms);
		              return entry.second.empty();
	              });
}

} // namespace vpn::server
