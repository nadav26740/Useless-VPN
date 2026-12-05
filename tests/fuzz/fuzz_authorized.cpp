/**
 * @file fuzz_authorized.cpp
 * @brief The server's authorized_clients parser (SRD/docs/10-server-config-and-admin.md). The file
 *        is written by admins and by `vpnserverctl`, and `reload` reads it while clients run.
 */
#include "fuzz_util.hpp"
#include "vpn/server/authorized.hpp"

using namespace vpn;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	const fuzz::Input input(data, size);
	server::AuthorizedClients clients(TunConfig::Ip4{ 10, 8, 0, 0 });
	FileError error;

	if (Err::ok != clients.parse(input.text(), error))
	{
		FUZZ_CHECK(!error.reason.empty());
	}
	return 0;
}
