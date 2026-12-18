#include "vpn/os/tun_io.hpp"

#include "vpn/protocol.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <unistd.h>
#include <utility>

namespace vpn::os
{

namespace
{

/** @return The room a read may fill: the tailroom, less the tag that sealing adds. */
std::span<std::uint8_t> read_room(PacketBuffer& buffer) noexcept
{
	const std::span<std::uint8_t> room = buffer.tailroom();

	return room.first(room.size() - std::min(room.size(), proto::TAG_SIZE));
}

iovec part(std::span<const std::uint8_t> bytes) noexcept
{
	return { const_cast<std::uint8_t*>(bytes.data()), bytes.size() };
}

} // namespace

TunReader::TunReader(BufferPool& pool, bool offload, Sink sink)
    : pool_(pool), sink_(std::move(sink)), super_(offload ? offload::MAX_SUPER_READ : 0, 0)
{
}

Err TunReader::read_burst(int fd)
{
	return super_.empty() ? read_burst_plain(fd) : read_burst_offload(fd);
}

std::uint64_t TunReader::dropped() const noexcept
{
	return dropped_;
}

Err TunReader::read_burst_plain(int fd)
{
	for (std::size_t i = 0; proto::IO_BATCH > i; ++i)
	{
		BufferPtr buffer = pool_.acquire();

		if (nullptr == buffer)
		{
			return Err::ok; // every buffer is in use: read again on the next wakeup
		}
		const std::span<std::uint8_t> room = read_room(*buffer);
		const ssize_t size = ::read(fd, room.data(), room.size());

		if (0 > size && EINTR == errno)
		{
			continue;
		}
		if (0 > size)
		{
			return (EAGAIN == errno || EWOULDBLOCK == errno) ? Err::ok : Err::io;
		}
		if (0 == size)
		{
			return Err::ok;
		}
		(void)buffer->append(static_cast<std::size_t>(size));
		if (!sink_(std::move(buffer)))
		{
			return Err::ok;
		}
	}
	return Err::ok;
}

Err TunReader::read_burst_offload(int fd)
{
	// The budget is packets, as without offloads, not reads: one read can be 45 segments, and 64
	// of them in one burst would pass TCP_HIGH_WATER on the server before the flush.
	for (std::size_t packets = 0; proto::IO_BATCH > packets;)
	{
		BufferPtr buffer = pool_.acquire();

		if (nullptr == buffer)
		{
			return Err::ok;
		}
		// A packet that fits lands in the pool buffer. A bigger one goes on into super_, at the
		// offset where it follows on, so it can be made whole with one copy.
		std::array<std::uint8_t, offload::VNET_HEADER_SIZE> vnet{};
		const std::span<std::uint8_t> room =
		    read_room(*buffer).first(std::min(read_room(*buffer).size(), super_.size()));
		std::array<iovec, 3> parts{ { { vnet.data(), vnet.size() },
			                          { room.data(), room.size() },
			                          { super_.data() + room.size(), super_.size() - room.size() } } };
		const ssize_t size = ::readv(fd, parts.data(), static_cast<int>(parts.size()));

		if (0 > size && EINTR == errno)
		{
			continue;
		}
		if (0 > size)
		{
			return (EAGAIN == errno || EWOULDBLOCK == errno) ? Err::ok : Err::io;
		}
		if (0 == size)
		{
			return Err::ok;
		}
		++packets; // a read that is dropped counts too
		const auto read = static_cast<std::size_t>(size);
		const std::size_t length = (vnet.size() < read) ? read - vnet.size() : 0;
		const offload::VnetHeader header = offload::VnetHeader::read(vnet);

		if (offload::VnetHeader::GSO_NONE != header.gso_type)
		{
			bool more = true;

			std::copy_n(room.data(), std::min(length, room.size()), super_.data());
			buffer.reset();
			packets += split(header, length, more) - 1;
			if (!more)
			{
				return Err::ok;
			}
			continue;
		}
		if (room.size() < length ||
		    Err::ok != offload::complete_checksum(header, room.first(length)))
		{
			++dropped_;
			continue;
		}
		(void)buffer->append(length);
		if (!sink_(std::move(buffer)))
		{
			return Err::ok;
		}
	}
	return Err::ok;
}

std::size_t TunReader::split(const offload::VnetHeader& header, std::size_t size, bool& more)
{
	if (Err::ok != splitter_.start(header, std::span(super_).first(size)))
	{
		++dropped_; // not a super-packet the splitter knows, or an offload never asked for
		return 1;
	}
	const std::size_t segments = splitter_.remaining();

	while (0 != splitter_.remaining())
	{
		BufferPtr segment = pool_.acquire();

		if (nullptr == segment)
		{
			dropped_ += splitter_.remaining(); // as a full link would
			break;
		}
		const std::size_t written = splitter_.next(read_room(*segment));

		if (0 == written)
		{
			++dropped_; // a segment bigger than a buffer: the splitter drops the rest
			break;
		}
		(void)segment->append(written);
		if (!sink_(std::move(segment)))
		{
			more = false;
			break;
		}
	}
	return std::max<std::size_t>(segments, 1);
}

TunWriter::TunWriter(bool offload)
    : coalescer_(offload ? std::make_unique<offload::Coalescer>() : nullptr)
{
}

Err TunWriter::write(int fd, std::span<const std::uint8_t> packet) noexcept
{
	if (nullptr == coalescer_)
	{
		const std::array<iovec, 1> parts{ part(packet) };
		const Err err = put(fd, parts, false);

		written_ += (Err::ok == err) ? 1U : 0U;
		written_bytes_ += (Err::ok == err) ? packet.size() : 0U;
		dropped_ += (Err::again == err) ? 1U : 0U;
		return err;
	}
	if (coalesce_ && coalescer_->add(packet))
	{
		return Err::ok;
	}
	if (!coalescer_->empty())
	{
		if (Err::io == flush(fd))
		{
			return Err::io;
		}
		if (coalesce_ && coalescer_->add(packet))
		{
			return Err::ok;
		}
	}
	return write_alone(fd, packet, false);
}

Err TunWriter::flush(int fd) noexcept
{
	if (nullptr == coalescer_ || coalescer_->empty())
	{
		return Err::ok;
	}
	const std::size_t segments = coalescer_->segments();
	const std::size_t bytes = coalescer_->bytes();
	const std::span<const std::uint8_t> joined = coalescer_->finish();
	const std::array<iovec, 1> parts{ part(joined) };
	const Err err = put(fd, parts, 1 < segments);

	if (Err::invalid != err)
	{
		written_ += (Err::ok == err) ? segments : 0;
		written_bytes_ += (Err::ok == err) ? bytes : 0;
		dropped_ += (Err::again == err) ? segments : 0;
		return (Err::io == err) ? Err::io : Err::ok;
	}
	// The kernel refused the joined packet. Its segments are still good, so they go one by one,
	// and joining stops: a refusal says something about this kernel, not this packet.
	const offload::VnetHeader header =
	    offload::VnetHeader::read(joined.first<offload::VNET_HEADER_SIZE>());
	offload::GsoSplitter splitter;
	std::array<std::uint8_t, proto::MAX_MTU> segment{};

	if (offload::VnetHeader::GSO_UDP_L4 == header.gso_type)
	{
		coalescer_->stop_udp();
	}
	else
	{
		coalesce_ = false;
	}
	if (Err::ok != splitter.start(header, joined.subspan(offload::VNET_HEADER_SIZE)))
	{
		dropped_ += segments;
		return Err::ok;
	}
	for (std::size_t size = 0; 0 != (size = splitter.next(segment));)
	{
		if (Err::io == write_alone(fd, std::span(segment).first(size), true))
		{
			return Err::io;
		}
	}
	return Err::ok;
}

void TunWriter::discard() noexcept
{
	if (nullptr != coalescer_)
	{
		dropped_ += coalescer_->segments();
		(void)coalescer_->finish();
	}
}

bool TunWriter::coalescing() const noexcept
{
	return nullptr != coalescer_ && coalesce_;
}

std::uint64_t TunWriter::written() const noexcept
{
	return written_;
}

std::uint64_t TunWriter::written_bytes() const noexcept
{
	return written_bytes_;
}

std::uint64_t TunWriter::dropped() const noexcept
{
	return dropped_;
}

Err TunWriter::write_alone(int fd, std::span<const std::uint8_t> packet, bool refusable) noexcept
{
	static constexpr std::array<std::uint8_t, offload::VNET_HEADER_SIZE> NO_OFFLOAD{};
	const std::array<iovec, 2> parts{ part(NO_OFFLOAD), part(packet) };
	Err err = put(fd, parts, refusable);

	if (Err::invalid == err)
	{
		err = Err::again; // a refused segment is dropped
	}
	written_ += (Err::ok == err) ? 1U : 0U;
	written_bytes_ += (Err::ok == err) ? packet.size() : 0U;
	dropped_ += (Err::again == err) ? 1U : 0U;
	return err;
}

Err TunWriter::put(int fd, std::span<const iovec> parts, bool refusable) noexcept
{
	while (true)
	{
		if (0 <= ::writev(fd, parts.data(), static_cast<int>(parts.size())))
		{
			return Err::ok;
		}
		if (EINTR == errno)
		{
			continue;
		}
		if (EAGAIN == errno || EWOULDBLOCK == errno)
		{
			return Err::again;
		}
		return (refusable && EINVAL == errno) ? Err::invalid : Err::io;
	}
}

} // namespace vpn::os
