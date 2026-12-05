/**
 * @file fuzz_packet.cpp
 * @brief Opening UDP datagrams (SRD/docs/02-protocol.md §3, §5).
 *
 * Input: a mode byte, then
 * - mode even: a datagram from the network, opened by the server. Almost all fail; nothing may
 *   crash, and a datagram that opens must have had a valid header.
 * - mode odd: a plaintext that the client seals, a byte position and an XOR mask. The server must
 *   open the datagram exactly when the mask is 0, and get the plaintext back.
 */
#include "fuzz_util.hpp"
#include "vpn/framing.hpp"
#include "vpn/packet.hpp"

#include <algorithm>

using namespace vpn;

namespace
{

constexpr std::uint32_t SESSION_ID = 0xA1B20003;

/** Both sides' keys from the same first secret. */
struct Keys
{
	SessionKeys client{ Role::client };
	SessionKeys server{ Role::server };

	Keys()
	{
		crypto::SecretKey secret;

		std::ranges::fill(secret.span(), 0x5A);
		FUZZ_CHECK(Err::ok == client.install_initial(secret));
		FUZZ_CHECK(Err::ok == server.install_initial(secret));
	}
};

void open_from_network(fuzz::Input& input)
{
	Keys keys;
	PacketCodec codec(keys.server);
	PacketBuffer buffer;
	const std::span<const std::uint8_t> datagram =
	    input.take(PacketBuffer::DEFAULT_CAPACITY - PacketBuffer::DEFAULT_HEADROOM);
	std::uint32_t id = 0;
	PacketKind kind = PacketKind::tunnel;

	std::ranges::copy(datagram, buffer.append(datagram.size()));
	if (Err::ok != pull_session_id(buffer, id))
	{
		FUZZ_CHECK(proto::UDP_PREFIX_SIZE > datagram.size());
		return;
	}
	if (Err::ok == codec.open(buffer, 0, kind))
	{
		// Only a forged tag gets here, which would be a broken AEAD.
		FUZZ_CHECK(0 == (datagram[proto::UDP_PREFIX_SIZE] & 0xFEU));
	}
}

void seal_and_tamper(fuzz::Input& input)
{
	Keys keys;
	PacketCodec sealer(keys.client);
	PacketCodec opener(keys.server);
	const std::uint16_t position = static_cast<std::uint16_t>((input.byte() << 8U) | input.byte());
	const std::uint8_t mask = input.byte();
	const PacketKind kind = (0 != (input.byte() & 1U)) ? PacketKind::tunnel : PacketKind::control;
	const std::span<const std::uint8_t> plain = input.take(proto::MAX_MTU);
	PacketBuffer buffer;
	PacketKind got = PacketKind::tunnel;

	std::ranges::copy(plain, buffer.append(plain.size()));
	FUZZ_CHECK(Err::ok == sealer.seal(buffer, kind));
	FUZZ_CHECK(Err::ok == push_session_id(buffer, SESSION_ID));
	buffer.data()[position % buffer.data().size()] ^= mask;

	std::uint32_t id = 0;

	FUZZ_CHECK(Err::ok == pull_session_id(buffer, id));
	const bool opened = Err::ok == opener.open(buffer, 0, got);

	// A changed session_id isn't part of the AEAD input: only a lookup would miss.
	const bool header_or_body_changed = 0 != mask && proto::UDP_PREFIX_SIZE <= position % (
	    proto::UDP_PREFIX_SIZE + proto::HEADER_SIZE + plain.size() + proto::TAG_SIZE);

	FUZZ_CHECK(opened != header_or_body_changed);
	if (opened)
	{
		FUZZ_CHECK(kind == got);
		FUZZ_CHECK(std::ranges::equal(plain, buffer.data()));
		FUZZ_CHECK(0 != mask || SESSION_ID == id);
	}
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);

	if (0 == (input.byte() & 1U))
	{
		open_from_network(input);
	}
	else
	{
		seal_and_tamper(input);
	}
	return 0;
}
