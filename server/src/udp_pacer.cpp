#include "vpn/server/udp_pacer.hpp"

#include "vpn/protocol.hpp"

#include <algorithm>
#include <limits>
#include <new>

namespace vpn::server
{

namespace
{

constexpr std::int64_t CREDIT_PER_BYTE = 8000;
constexpr std::uint64_t KBIT_PER_MBIT = 1000;
constexpr std::uint64_t BITS_PER_BYTE = 8;
constexpr std::uint64_t MAX_ELAPSED_NS = 1'000'000'000; // pays any debt, and can't overflow

static_assert(std::numeric_limits<std::uint8_t>::max() >= SLOT_COUNT - 1);

} // namespace

UdpPacer::UdpPacer(std::uint32_t rate_mbit)
    : rate_mbit_(std::clamp(rate_mbit, 1U, MAX_RATE_MBIT)),
      client_queue_(std::clamp<std::size_t>(rate_mbit_ * KBIT_PER_MBIT * QUEUE_MS / BITS_PER_BYTE /
                                                proto::DEFAULT_MTU,
                                            MIN_CLIENT_QUEUE, MAX_CLIENT_QUEUE))
{
	active_.reserve(SLOT_COUNT);
}

bool UdpPacer::push(std::uint32_t session_id, BufferPtr packet, std::uint64_t now_ns) noexcept
{
	const std::uint8_t slot = slot_of(session_id);
	Client& client = clients_[slot];

	if (session_id != client.session_id)
	{
		while (0 != client.count)
		{
			pop(client).reset();
		}
		client.session_id = session_id;
		client.credit = 0;
		client.refilled_ns = 0;
	}
	if (client.ring.empty())
	{
		try
		{
			client.ring.resize(client_queue_);
		}
		catch (const std::bad_alloc&)
		{
			++dropped_;
			return false;
		}
	}
	if (client.ring.size() == client.count || MAX_QUEUED <= queued_)
	{
		++dropped_;
		return false;
	}
	if (0 == client.count)
	{
		refill(client, now_ns, IDLE_CREDIT_NS);
		if (active_.end() == std::ranges::find(active_, slot)) // still there after drain()
		{
			active_.push_back(slot);
		}
	}
	client.ring[(client.head + client.count) % client.ring.size()] = std::move(packet);
	++client.count;
	++queued_;
	return true;
}

std::size_t UdpPacer::queued() const noexcept
{
	return queued_;
}

std::uint64_t UdpPacer::dropped() const noexcept
{
	return dropped_;
}

std::size_t UdpPacer::client_queue() const noexcept
{
	return client_queue_;
}

std::uint64_t UdpPacer::wait_ns() const noexcept
{
	std::uint64_t wait = 0;

	for (const std::uint8_t slot : active_)
	{
		const Client& client = clients_[slot];

		if (0 != client.count)
		{
			// One more than the debt: a packet needs credit above 0.
			const std::uint64_t debt =
			    (0 < client.credit) ? 0 : static_cast<std::uint64_t>(-client.credit) + 1;
			const std::uint64_t own = std::max<std::uint64_t>(1, (debt + rate_mbit_ - 1) / rate_mbit_);

			wait = (0 == wait) ? own : std::min(wait, own);
		}
	}
	return wait;
}

std::int64_t UdpPacer::cost(std::size_t bytes) noexcept
{
	return static_cast<std::int64_t>(bytes) * CREDIT_PER_BYTE;
}

void UdpPacer::refill(Client& client, std::uint64_t now_ns, std::uint64_t limit_ns) const noexcept
{
	const std::uint64_t elapsed = std::min(now_ns - client.refilled_ns, MAX_ELAPSED_NS);

	client.credit = std::min(client.credit + static_cast<std::int64_t>(elapsed * rate_mbit_),
	                         static_cast<std::int64_t>(limit_ns * rate_mbit_));
	client.refilled_ns = now_ns;
}

BufferPtr UdpPacer::pop(Client& client) noexcept
{
	BufferPtr packet = std::move(client.ring[client.head]);

	client.head = (client.head + 1) % client.ring.size();
	--client.count;
	--queued_;
	return packet;
}

} // namespace vpn::server
