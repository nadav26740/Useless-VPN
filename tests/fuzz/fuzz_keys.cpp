/**
 * @file fuzz_keys.cpp
 * @brief Key texts that users hand over: client bundles (`vpnctl import`), known_hosts lines and
 *        base64 keys. Whatever parses must write back as text that parses the same.
 *
 * Input: a selector byte, then the text.
 */
#include "fuzz_util.hpp"
#include "vpn/bundle.hpp"
#include "vpn/keyfile.hpp"

#include <algorithm>
#include <string>

using namespace vpn;

namespace
{

void bundle_round_trip(std::string_view text)
{
	bundle::Bundle parsed;
	bundle::Bundle again;
	std::string written;

	if (Err::ok != bundle::parse(text, parsed))
	{
		return;
	}
	FUZZ_CHECK(bundle::valid_name(parsed.name));
	FUZZ_CHECK(Err::ok == bundle::serialize(parsed, written));
	FUZZ_CHECK(Err::ok == bundle::parse(written, again));
	FUZZ_CHECK(parsed.name == again.name && parsed.created == again.created);
	FUZZ_CHECK(std::ranges::equal(parsed.seed.span(), again.seed.span()));
	FUZZ_CHECK(parsed.server.ip == again.server.ip && parsed.server.key == again.server.key);
	FUZZ_CHECK(parsed.client_conf == again.client_conf);
}

void known_host_round_trip(std::string_view text)
{
	keyfile::KnownHost host;
	keyfile::KnownHost again;

	if (Err::ok != keyfile::parse_known_host(text, host))
	{
		return;
	}
	FUZZ_CHECK(Err::ok == keyfile::parse_known_host(keyfile::known_host_text(host), again));
	FUZZ_CHECK(host.ip == again.ip && host.key == again.key);
}

void key_round_trip(std::string_view text)
{
	crypto::PublicKey key{};

	if (Err::ok != keyfile::decode_key(text, key))
	{
		return;
	}
	(void)keyfile::fingerprint(key);
	// public_text() is "ed25519 <base64>": its base64 must decode to the same key.
	const std::string written = keyfile::public_text(key);
	crypto::PublicKey again{};

	FUZZ_CHECK(written.starts_with("ed25519 "));
	FUZZ_CHECK(Err::ok == keyfile::decode_key(std::string_view(written).substr(8), again));
	FUZZ_CHECK(key == again);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);
	const std::uint8_t selector = input.byte();
	const std::string_view text = input.text();

	switch (selector % 3)
	{
	case 0:
		bundle_round_trip(text);
		break;
	case 1:
		known_host_round_trip(text);
		break;
	default:
		key_round_trip(text);
		break;
	}
	return 0;
}
