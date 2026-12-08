#include "vpn/server/tun_router.hpp"

#include "vpn/protocol.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <new>
#include <sys/uio.h>
#include <unistd.h>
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
		super_.assign(tun_offload ? offload::MAX_SUPER_READ : 0, 0);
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

		                       if (0 == status && router->super_.empty())
		                       {
			                       router->read_burst();
		                       }
		                       else if (0 == status)
		                       {
			                       router->read_burst_offload();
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
	return dropped_;
}

/** @brief Reads up to IO_BATCH packets, routes them, then sends them in one go. */
void TunRouter::read_burst() noexcept
{
	for (std::size_t i = 0; proto::IO_BATCH > i; ++i)
	{
		BufferPtr buffer = pool_.acquire();

		if (nullptr == buffer)
		{
			break; // every buffer waits to be sent: read again on the next wakeup
		}
		const std::span<std::uint8_t> room = buffer->tailroom();
		const ssize_t size = ::read(tun_fd_, room.data(), room.size());

		if (0 > size && EINTR == errno)
		{
			continue;
		}
		if (0 > size && EAGAIN != errno)
		{
			stop();
			on_fatal_("vpns0 read error");
			return;
		}
		if (0 >= size)
		{
			break;
		}
		(void)buffer->append(static_cast<std::size_t>(size));
		(void)route(std::move(buffer));
	}
	sender_.flush();
}

void TunRouter::read_burst_offload() noexcept
{
	// The budget is packets, as in read_burst(), not reads: one read can be 45 segments, and a
	// burst of 64 of them would fill the TCP backlog (TCP_HIGH_WATER) and drop most of it.
	for (std::size_t packets = 0; proto::IO_BATCH > packets;)
	{
		BufferPtr buffer = pool_.acquire();

		if (nullptr == buffer)
		{
			break; // every buffer waits to be sent: read again on the next wakeup
		}
		// A packet that fits lands in the pool buffer. A bigger one goes on into super_, at the
		// offset where it follows on, so it can be made whole with one copy.
		std::array<std::uint8_t, offload::VNET_HEADER_SIZE> vnet{};
		const std::span<std::uint8_t> room = buffer->tailroom().first(
		    std::min(buffer->tailroom().size(), super_.size()));
		std::array<iovec, 3> parts{ { { vnet.data(), vnet.size() },
			                          { room.data(), room.size() },
			                          { super_.data() + room.size(), super_.size() - room.size() } } };
		const ssize_t size = ::readv(tun_fd_, parts.data(), static_cast<int>(parts.size()));

		if (0 > size && EINTR == errno)
		{
			continue;
		}
		if (0 > size && EAGAIN != errno)
		{
			stop();
			on_fatal_("vpns0 read error");
			return;
		}
		if (0 >= size)
		{
			break;
		}
		++packets; // a read that is dropped counts too
		const auto read = static_cast<std::size_t>(size);
		const std::size_t length = (vnet.size() < read) ? read - vnet.size() : 0;
		const offload::VnetHeader header = offload::VnetHeader::read(vnet);

		if (offload::VnetHeader::GSO_NONE != header.gso_type)
		{
			std::copy_n(room.data(), std::min(length, room.size()), super_.data());
			buffer.reset();
			packets += std::max<std::size_t>(route_segments(header, length), 1) - 1;
			continue;
		}
		if (room.size() < length ||
		    Err::ok != offload::complete_checksum(header, room.first(length)))
		{
			++dropped_;
			continue;
		}
		(void)buffer->append(length);
		(void)route(std::move(buffer));
	}
	sender_.flush();
}

std::size_t TunRouter::route_segments(const offload::VnetHeader& header, std::size_t size) noexcept
{
	if (Err::ok != splitter_.start(header, std::span(super_).first(size)))
	{
		++dropped_; // not a TCP packet the splitter knows: UDP_L4 is never asked for
		return 1;
	}
	const std::size_t segments = splitter_.remaining();

	while (0 != splitter_.remaining())
	{
		BufferPtr segment = pool_.acquire();

		if (nullptr == segment)
		{
			dropped_ += splitter_.remaining(); // TCP sends them again
			return segments;
		}
		// Leave room for the tag that sealing adds.
		const std::span<std::uint8_t> room = segment->tailroom();
		const std::size_t written =
		    splitter_.next(room.first(room.size() - std::min(room.size(), proto::TAG_SIZE)));

		if (0 == written)
		{
			++dropped_; // a segment bigger than a buffer: the splitter drops the rest
			return segments;
		}
		(void)segment->append(written);
		(void)route(std::move(segment));
	}
	return segments;
}

} // namespace vpn::server
