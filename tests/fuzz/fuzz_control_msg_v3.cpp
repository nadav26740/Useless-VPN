/**
 * @file fuzz_control_msg_v3.cpp
 * @brief ctrl::decode in protocol version 3, with the fields of HELLO and WELCOME
 *        (SRD/docs/02-protocol.md §4.6 and §6). HELLO and WELCOME have many encodings (order,
 *        unknown fields), so for them the check is that encoding is stable, not that it gives the
 *        input back.
 */
#include "fuzz_util.hpp"
#include "vpn/control_msg.hpp"

#include <algorithm>
#include <vector>

using namespace vpn;

namespace
{

template <class Message>
void check_common(const Message& message)
{
	FUZZ_CHECK(message.software_version.empty() || is_software_version(message.software_version));
	FUZZ_CHECK(proto::MAX_FRAME_BODY <= message.max_frame_body);
	FUZZ_CHECK(!message.reserved);
}

void check_values(const ctrl::Body& body)
{
	if (const auto* const hello = std::get_if<Hello>(&body))
	{
		Welcome welcome;

		check_common(*hello);
		FUZZ_CHECK(!hello->udp_ciphers.empty() && Hello::MAX_LIST >= hello->udp_ciphers.size());
		FUZZ_CHECK(!hello->rekey_methods.empty() &&
		           Hello::MAX_LIST >= hello->rekey_methods.size());
		FUZZ_CHECK(Err::ok != choose(*hello, welcome) || is_answer(welcome, *hello));
	}
	else if (const auto* const welcome = std::get_if<Welcome>(&body))
	{
		check_common(*welcome);
		FUZZ_CHECK(is_valid(welcome->tunnel));
	}
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	const fuzz::Input input(data, size);
	ctrl::Message message;
	ctrl::Message again;
	std::vector<std::uint8_t> encoded;
	std::vector<std::uint8_t> encoded_again;

	if (Err::ok != ctrl::decode(input.rest(), message, proto::Version::v3))
	{
		return 0;
	}
	const ctrl::Type type = ctrl::type_of(message.body);
	const bool opening = ctrl::Type::hello == type || ctrl::Type::welcome == type;

	FUZZ_CHECK(input.rest().front() == static_cast<std::uint8_t>(type));
	if (const auto* const unsupported = std::get_if<ctrl::Unsupported>(&message.body))
	{
		FUZZ_CHECK(opening == (0 != unsupported->field));
		FUZZ_CHECK(Err::invalid == ctrl::encode(message, encoded));
		return 0;
	}
	check_values(message.body);
	FUZZ_CHECK(Err::ok == ctrl::encode(message, encoded));
	FUZZ_CHECK(opening || std::ranges::equal(encoded, input.rest()));
	FUZZ_CHECK(Err::ok == ctrl::decode(encoded, again, proto::Version::v3));
	FUZZ_CHECK(Err::ok == ctrl::encode(again, encoded_again));
	FUZZ_CHECK(encoded == encoded_again);
	return 0;
}
