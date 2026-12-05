#include "vpn/client/backoff.hpp"

#include "vpn/crypto.hpp"
#include "vpn/protocol.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace vpn::client
{

std::uint32_t random_u32() noexcept
{
	std::array<std::uint8_t, 4> bytes{};

	if (Err::ok != crypto::random_bytes(bytes))
	{
		return UINT32_MAX;
	}
	return (std::uint32_t{ bytes[0] } << 24U) | (std::uint32_t{ bytes[1] } << 16U) |
	       (std::uint32_t{ bytes[2] } << 8U) | bytes[3];
}

BackoffPolicy::BackoffPolicy(RandomSource random)
    : random_(std::move(random)), ceiling_ms_(proto::BACKOFF_INITIAL_MS)
{
}

std::uint64_t BackoffPolicy::next_delay_ms()
{
	const std::uint64_t half = ceiling_ms_ / 2;
	const std::uint64_t delay = half + (((ceiling_ms_ - half) * random_()) >> 32U);

	ceiling_ms_ = std::min(ceiling_ms_ * 2, proto::BACKOFF_MAX_MS);
	return delay;
}

void BackoffPolicy::reset() noexcept
{
	ceiling_ms_ = proto::BACKOFF_INITIAL_MS;
}

std::uint64_t BackoffPolicy::ceiling_ms() const noexcept
{
	return ceiling_ms_;
}

} // namespace vpn::client
