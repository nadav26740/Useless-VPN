#include "vpn/framing.hpp"

#include "vpn/bytes.hpp"

#include <algorithm>

namespace vpn
{

namespace
{

constexpr bool type_valid(std::uint8_t type) noexcept
{
	return proto::FRAME_CONTROL == type || proto::FRAME_DATA == type;
}

} // namespace

/** @brief Checks the header field that the last received byte completed, if any. */
bool TcpFramer::header_valid() const noexcept
{
	if (proto::TCP_PREFIX_SIZE == header_size_)
	{
		const std::size_t size = bytes::get<std::uint16_t>(header_.data());

		return 1 <= size && proto::MAX_FRAME_BODY >= size;
	}
	return FRAME_HEADER_SIZE != header_size_ || type_valid(header_[proto::TCP_PREFIX_SIZE]);
}

Err TcpFramer::next(std::span<std::uint8_t>& input, Frame& frame) noexcept
{
	while (!failed_ && FRAME_HEADER_SIZE > header_size_)
	{
		if (input.empty())
		{
			return Err::again;
		}
		header_[header_size_] = input.front();
		++header_size_;
		input = input.subspan(1);
		failed_ = !header_valid();
	}
	if (failed_)
	{
		return Err::protocol;
	}

	const std::size_t size = bytes::get<std::uint16_t>(header_.data()) - std::size_t{ 1 };
	const std::span<std::uint8_t> part = input.first(std::min(size - content_size_, input.size()));

	input = input.subspan(part.size());
	frame.type = header_[proto::TCP_PREFIX_SIZE];
	if (size == part.size())
	{
		frame.content = part; // the whole content is in this read, so it isn't copied
	}
	else
	{
		std::ranges::copy(part, content_.data() + content_size_);
		content_size_ += part.size();
		if (size > content_size_)
		{
			return Err::again;
		}
		frame.content = std::span(content_).first(size);
	}
	header_size_ = 0;
	content_size_ = 0;
	return Err::ok;
}

Err push_frame_header(PacketBuffer& buffer, std::uint8_t type) noexcept
{
	const std::size_t size = buffer.data().size();

	if (!type_valid(type) || MAX_FRAME_CONTENT < size)
	{
		return Err::invalid;
	}
	std::uint8_t* const header = buffer.prepend(FRAME_HEADER_SIZE);

	if (nullptr == header)
	{
		return Err::invalid;
	}
	bytes::put(header, static_cast<std::uint16_t>(size + 1));
	header[proto::TCP_PREFIX_SIZE] = type;
	return Err::ok;
}

Err push_session_id(PacketBuffer& buffer, std::uint32_t session_id) noexcept
{
	std::uint8_t* const prefix = buffer.prepend(proto::UDP_PREFIX_SIZE);

	if (nullptr == prefix)
	{
		return Err::invalid;
	}
	bytes::put(prefix, session_id);
	return Err::ok;
}

Err pull_session_id(PacketBuffer& buffer, std::uint32_t& session_id) noexcept
{
	const std::uint8_t* const prefix = buffer.data().data();

	if (!buffer.trim(proto::UDP_PREFIX_SIZE, 0))
	{
		return Err::protocol;
	}
	session_id = bytes::get<std::uint32_t>(prefix);
	return Err::ok;
}

} // namespace vpn
