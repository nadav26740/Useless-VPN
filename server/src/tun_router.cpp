#include "vpn/server/tun_router.hpp"

#include "vpn/protocol.hpp"

#include <algorithm>
#include <new>
#include <utility>

namespace vpn::server
{

namespace
{

constexpr std::size_t IPV4_HEADER = 20;
constexpr std::size_t IPV4_DESTINATION = 16;
constexpr std::size_t IPV6_HEADER = 40;
constexpr std::size_t IPV6_DESTINATION = 24;
constexpr std::size_t IPV6_PREFIX = 8; // bytes of a /64

std::optional<std::uint8_t> client_slot(std::uint8_t last_byte) noexcept
{
	return (FIRST_SLOT <= last_byte && LAST_SLOT >= last_byte) ? std::optional(last_byte)
	                                                           : std::nullopt;
}

} // namespace

std::optional<std::uint8_t> destination_slot(std::span<const std::uint8_t> packet,
                                             const VpnNetwork& network) noexcept
{
	const unsigned version = packet.empty() ? 0U : (packet[0] >> 4U);

	if (4 == version && IPV4_HEADER <= packet.size())
	{
		const auto destination = packet.subspan(IPV4_DESTINATION, 4);

		return std::equal(network.subnet.begin(), network.subnet.end() - 1, destination.begin())
		           ? client_slot(destination.back())
		           : std::nullopt;
	}
	if (6 == version && IPV6_HEADER <= packet.size() && network.subnet6)
	{
		const auto destination = packet.subspan(IPV6_DESTINATION, 16);

		// Client addresses are the subnet plus the slot, e.g. fd00:8::17.
		return (std::equal(network.subnet6->begin(), network.subnet6->begin() + IPV6_PREFIX,
		                   destination.begin()) &&
		        std::all_of(destination.begin() + IPV6_PREFIX, destination.end() - 1,
		                    [](std::uint8_t b) { return 0 == b; }))
		           ? client_slot(destination.back())
		           : std::nullopt;
	}
	return std::nullopt;
}

TunRouter::TunRouter(std::uint8_t worker, const VpnNetwork& network, const SlotOwners& owners,
                     SessionTable& sessions, BufferPool& pool, ServerSender& sender,
                     Handover handover)
    : worker_(worker), network_(network), owners_(owners), sessions_(sessions), pool_(pool),
      sender_(sender), handover_(std::move(handover))
{
}

Err TunRouter::start(loop::EventLoop& loop, int tun_fd, FatalHandler on_fatal, bool tun_offload)
{
	try
	{
		reader_ = std::make_unique<os::TunReader>(pool_, tun_offload,
		                                          [this](BufferPtr packet)
		                                          {
			                                          (void)route(std::move(packet));
			                                          return nullptr != poll_;
		                                          });
	}
	catch (const std::bad_alloc&)
	{
		return Err::no_memory;
	}
	poll_ = loop::make_handle<uv_poll_t>([&](uv_poll_t* poll)
	                                     { return uv_poll_init(loop.get(), poll, tun_fd); });
	if (nullptr == poll_)
	{
		return Err::io;
	}
	tun_fd_ = tun_fd;
	on_fatal_ = std::move(on_fatal);
	poll_->data = this;
	if (0 != uv_poll_start(poll_.get(), UV_READABLE,
	                       [](uv_poll_t* poll, int status, int /*events*/) noexcept
	                       {
		                       auto* const router = static_cast<TunRouter*>(poll->data);

		                       if (0 == status)
		                       {
			                       router->read_burst();
		                       }
	                       }))
	{
		poll_.reset();
		return Err::io;
	}
	return Err::ok;
}

void TunRouter::stop() noexcept
{
	poll_.reset();
}

bool TunRouter::route(BufferPtr packet) noexcept
{
	const std::optional<std::uint8_t> slot = destination_slot(packet->data(), network_);

	if (!slot)
	{
		++dropped_;
		return false;
	}
	const std::uint8_t owner = owners_.get(*slot);

	if (worker_ == owner && nullptr != sessions_[*slot])
	{
		return sender_.send_packet(*sessions_[*slot], std::move(packet));
	}
	if (NO_WORKER != owner && worker_ != owner && handover_(owner, packet->data()))
	{
		return true;
	}
	++dropped_;
	return false;
}

bool TunRouter::deliver_handover(std::span<const std::uint8_t> packet) noexcept
{
	const std::optional<std::uint8_t> slot = destination_slot(packet, network_);
	BufferPtr buffer = pool_.acquire();

	if (!slot || nullptr == sessions_[*slot] || nullptr == buffer ||
	    buffer->tailroom().size() < packet.size())
	{
		++dropped_; // the session left or moved on while the packet waited
		return false;
	}
	std::ranges::copy(packet, buffer->append(packet.size()));
	const bool sent = sender_.send_packet(*sessions_[*slot], std::move(buffer));
	sender_.flush();
	return sent;
}

void TunRouter::flush() noexcept
{
	sender_.flush();
}

const VpnNetwork& TunRouter::network() const noexcept
{
	return network_;
}

std::uint64_t TunRouter::dropped() const noexcept
{
	return dropped_ + ((nullptr == reader_) ? 0 : reader_->dropped());
}

/** @brief Reads about IO_BATCH packets, routes them, then sends them in one go. */
void TunRouter::read_burst() noexcept
{
	if (Err::ok != reader_->read_burst(tun_fd_))
	{
		stop();
		on_fatal_("vpns0 read error");
		return;
	}
	sender_.flush();
}

} // namespace vpn::server
