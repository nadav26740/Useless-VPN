/**
 * @file buffer.hpp
 * @brief Packet buffers and their pool.
 *
 * A buffer is one block: headroom, data, tailroom. Headers grow into the headroom and the AEAD tag
 * into the tailroom, so a packet is never copied.
 */
#ifndef VPN_BUFFER_HPP
#define VPN_BUFFER_HPP

#include "vpn/protocol.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <span>
#include <vector>

namespace vpn
{

/** One packet with room around it. A call that fails changes nothing. */
class PacketBuffer
{
public:
	/** Room for the session_id and the packet header, rounded up so that the data is aligned. */
	static constexpr std::size_t DEFAULT_HEADROOM = 16;
	/** Fits a packet of MAX_MTU bytes with its headers and tag. */
	static constexpr std::size_t DEFAULT_CAPACITY = 2048;

	static_assert(proto::UDP_PREFIX_SIZE + proto::HEADER_SIZE <= DEFAULT_HEADROOM);
	static_assert(DEFAULT_HEADROOM + proto::MAX_MTU + proto::TAG_SIZE <= DEFAULT_CAPACITY);

	/**
	 * @brief Creates an empty buffer. Throws std::invalid_argument when headroom > capacity.
	 * @param capacity Size of the whole block.
	 * @param headroom Free bytes in front of the data.
	 */
	explicit PacketBuffer(std::size_t capacity = DEFAULT_CAPACITY,
	                      std::size_t headroom = DEFAULT_HEADROOM);

	PacketBuffer(const PacketBuffer&) = delete;
	PacketBuffer& operator=(const PacketBuffer&) = delete;

	/** @return The packet. */
	[[nodiscard]] std::span<std::uint8_t> data() noexcept
	{
		return { block_.data() + offset_, size_ };
	}

	/** @return The packet. */
	[[nodiscard]] std::span<const std::uint8_t> data() const noexcept
	{
		return { block_.data() + offset_, size_ };
	}

	/** @return Number of free bytes in front of the data. */
	[[nodiscard]] std::size_t headroom() const noexcept
	{
		return offset_;
	}

	/** @return The free bytes after the data. Read a packet into them, then call append(). */
	[[nodiscard]] std::span<std::uint8_t> tailroom() noexcept
	{
		return std::span(block_).subspan(offset_ + size_);
	}

	/**
	 * @brief Adds bytes in front of the data.
	 * @param count Number of bytes. The caller fills them in.
	 * @return The first new byte, or nullptr when the headroom is too small.
	 */
	[[nodiscard]] std::uint8_t* prepend(std::size_t count) noexcept;

	/**
	 * @brief Adds bytes after the data. They keep the values they had in tailroom().
	 * @param count Number of bytes.
	 * @return The first new byte, or nullptr when the tailroom is too small.
	 */
	[[nodiscard]] std::uint8_t* append(std::size_t count) noexcept;

	/**
	 * @brief Removes bytes from both ends of the data.
	 * @param front Number of bytes to remove at the start.
	 * @param back Number of bytes to remove at the end.
	 * @return false when there is less data than that.
	 */
	[[nodiscard]] bool trim(std::size_t front, std::size_t back) noexcept;

	/** @brief Empties the buffer and restores its original headroom. */
	void reset() noexcept;

private:
	std::vector<std::uint8_t> block_;
	std::size_t original_headroom_;
	std::size_t offset_;
	std::size_t size_ = 0;
};

/**
 * A fixed number of buffers, all allocated up front. It has no lock: the pool and its buffers
 * belong to one thread. The pool must outlive its buffers, so its destructor aborts the program if
 * one is still in use.
 */
class BufferPool
{
public:
	/** Deleter that gives a buffer back to its pool. */
	class Returner
	{
	public:
		Returner() noexcept = default;

		explicit Returner(BufferPool& pool) noexcept : pool_(&pool)
		{
		}

		void operator()(PacketBuffer* buffer) const noexcept
		{
			pool_->put_back(buffer);
		}

	private:
		BufferPool* pool_ = nullptr;
	};

	using Ptr = std::unique_ptr<PacketBuffer, Returner>;

	/**
	 * @brief Allocates every buffer. Throws std::invalid_argument when headroom > capacity.
	 * @param count Number of buffers.
	 * @param capacity Size of each buffer's block.
	 * @param headroom Headroom of a fresh buffer.
	 */
	explicit BufferPool(std::size_t count, std::size_t capacity = PacketBuffer::DEFAULT_CAPACITY,
	                    std::size_t headroom = PacketBuffer::DEFAULT_HEADROOM);

	~BufferPool();

	BufferPool(const BufferPool&) = delete;
	BufferPool& operator=(const BufferPool&) = delete;

	/**
	 * @brief Takes an empty buffer. It returns to the pool when the pointer is destroyed.
	 * @return The buffer, or nullptr when all of them are in use.
	 */
	[[nodiscard]] Ptr acquire() noexcept;

	/** @return Number of free buffers. */
	[[nodiscard]] std::size_t available() const noexcept
	{
		return available_;
	}

private:
	void put_back(PacketBuffer* buffer) noexcept;

	std::deque<PacketBuffer> buffers_;
	std::vector<PacketBuffer*> free_; // only the first available_ entries are valid
	std::size_t available_ = 0;
};

using BufferPtr = BufferPool::Ptr;

} // namespace vpn

#endif // VPN_BUFFER_HPP
