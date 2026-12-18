#include "commands.hpp"

#include "vpn/crypto.hpp"
#include "vpn/keyfile.hpp"

#include <iostream>
#include <string>

namespace vpnctl
{

int keygen(Format format, Args args)
{
	vpn::crypto::SecretKey seed;
	vpn::crypto::PublicKey key{};

	if (1 != args.size() || args[0].empty() || args[0].starts_with('-'))
	{
		return usage(format);
	}
	const std::string path(args[0]);
	vpn::Err err = vpn::crypto::random_bytes(seed.span());
	if (vpn::Err::ok == err)
	{
		err = vpn::crypto::ed25519_public(seed, key);
	}
	if (vpn::Err::ok == err)
	{
		err = vpn::keyfile::save_seed(path, seed, false);
	}
	if (vpn::Err::ok != err)
	{
		return fail(format, EXIT_ERROR, "keygen_failed",
		            "can't create " + path + ": " +
		                (vpn::Err::busy == err ? "it already exists" : vpn::to_string(err)));
	}
	if (Format::json == format)
	{
		return print(vpn::json::Object().string("public_key", vpn::keyfile::public_text(key)))
		           ? EXIT_OK
		           : EXIT_ERROR;
	}
	std::cout << vpn::keyfile::public_text(key) << "\n" << std::flush;
	return std::cout ? EXIT_OK : EXIT_ERROR;
}

} // namespace vpnctl
