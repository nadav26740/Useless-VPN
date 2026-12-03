#include "vpn/buffer.hpp"

#include <cstdlib>
#include <stdexcept>

namespace vpn
{

PacketBuffer::PacketBuffer(std::size_t capacity, std::size_t headroom)
    : block_(capacity), original_headroom_(headroom), offset_(headroom)
{
	if (headroom > capacity)
	{
		throw std::invalid_argument("packet buffer: the headroom is larger than the buffer");
	}
}

std::uint8_t* PacketBuffer::prepend(std::size_t count) noexcept
{
	if (headroom() < count)
	{
		return nullptr;
	}
	offset_ -= count;
	size_ += count;
	return data().data();
}

std::uint8_t* PacketBuffer::append(std::size_t count) noexcept
{
	const std::span<std::uint8_t> room = tailroom();

	if (room.size() < count)
	{
		return nullptr;
	}
	size_ += count;
	return room.data();
}

bool PacketBuffer::trim(std::size_t front, std::size_t back) noexcept
{
	if (size_ < front || size_ - front < back)
	{
		return false;
	}
	offset_ += front;
	size_ -= front + back;
	return true;
}

void PacketBuffer::reset() noexcept
{
	offset_ = original_headroom_;
	size_ = 0;
}

BufferPool::BufferPool(std::size_t count, std::size_t capacity, std::size_t headroom)
{
	free_.reserve(count);
	for (std::size_t i = 0; count > i; ++i)
	{
		free_.push_back(&buffers_.emplace_back(capacity, headroom));
	}
	available_ = count;
}

BufferPool::~BufferPool()
{
	if (buffers_.size() != available_)
	{
		std::abort(); // the buffer's owner would later return it to freed memory
	}
}

BufferPool::Ptr BufferPool::acquire() noexcept
{
	if (0 == available_)
	{
		return nullptr;
	}
	--available_;
	free_[available_]->reset();
	return Ptr(free_[available_], Returner(*this));
}

void BufferPool::put_back(PacketBuffer* buffer) noexcept
{
	free_[available_] = buffer;
	++available_;
}

} // namespace vpn
