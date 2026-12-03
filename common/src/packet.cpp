#include "vpn/packet.hpp"

#include "vpn/bytes.hpp"
#include "vpn/crypto.hpp"
#include "vpn/protocol.hpp"

#include <cstddef>
#include <span>

namespace vpn
{

namespace
{

static_assert(crypto::TAG_SIZE == proto::TAG_SIZE);

// Header layout: flags, key_id, counter.
constexpr std::size_t KEY_ID_OFFSET = 1;
constexpr std::size_t COUNTER_OFFSET = 2;

/** @brief The nonce is four zero bytes, then the counter. */
crypto::Nonce make_nonce(std::uint64_t counter) noexcept
{
	crypto::Nonce nonce{};

	bytes::put(nonce.data() + nonce.size() - sizeof(counter), counter);
	return nonce;
}

} // namespace

PacketCodec::PacketCodec(SessionKeys& keys) noexcept : keys_(keys)
{
}

Err PacketCodec::seal(PacketBuffer& buffer, PacketKind kind) noexcept
{
	SendKey key;

	if (nullptr == buffer.prepend(proto::HEADER_SIZE) || nullptr == buffer.append(proto::TAG_SIZE))
	{
		return Err::invalid;
	}
	const Err err = keys_.next_send(key);

	if (Err::ok != err)
	{
		return err;
	}
	const std::span<std::uint8_t> packet = buffer.data();
	const std::span<std::uint8_t> header = packet.first(proto::HEADER_SIZE);

	header[0] = static_cast<std::uint8_t>(kind);
	header[KEY_ID_OFFSET] = key.key_id;
	bytes::put(header.data() + COUNTER_OFFSET, key.counter);
	return key.aead->seal(packet.subspan(proto::HEADER_SIZE), header, make_nonce(key.counter));
}

Err PacketCodec::open(PacketBuffer& buffer, std::uint64_t now_ms, PacketKind& kind) noexcept
{
	const std::span<std::uint8_t> packet = buffer.data();

	if (proto::HEADER_SIZE + proto::TAG_SIZE > packet.size() ||
	    static_cast<std::uint8_t>(PacketKind::tunnel) < packet[0])
	{
		return Err::protocol;
	}
	const std::span<std::uint8_t> header = packet.first(proto::HEADER_SIZE);
	const std::uint8_t key_id = header[KEY_ID_OFFSET];
	const auto counter = bytes::get<std::uint64_t>(header.data() + COUNTER_OFFSET);
	crypto::Aead* const aead = keys_.receive_key(key_id, counter, now_ms);

	if (nullptr == aead)
	{
		return Err::invalid;
	}
	const Err err = aead->open(packet.subspan(proto::HEADER_SIZE), header, make_nonce(counter));

	if (Err::ok != err)
	{
		return err;
	}
	keys_.packet_authenticated(key_id, counter, now_ms);
	kind = static_cast<PacketKind>(header[0]);
	return buffer.trim(proto::HEADER_SIZE, proto::TAG_SIZE) ? Err::ok : Err::protocol;
}

} // namespace vpn
