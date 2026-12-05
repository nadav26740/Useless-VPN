/**
 * @file fuzz_control_msg.cpp
 * @brief ctrl::decode on any bytes. A message that decodes must encode back to the same bytes:
 *        the format has exactly one encoding for each message (SRD/docs/02-protocol.md §6).
 */
#include "fuzz_util.hpp"
#include "vpn/control_msg.hpp"

#include <algorithm>
#include <vector>

using namespace vpn;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	const fuzz::Input input(data, size);
	ctrl::Message message;

	if (Err::ok != ctrl::decode(input.rest(), message))
	{
		return 0;
	}
	std::vector<std::uint8_t> encoded;
	const ctrl::Type type = ctrl::type_of(message.body);

	(void)ctrl::to_string(type);
	(void)ctrl::is_allowed(type, ctrl::Channel::tcp);
	FUZZ_CHECK(Err::ok == ctrl::encode(message, encoded));
	FUZZ_CHECK(std::ranges::equal(encoded, input.rest()));
	return 0;
}
