#include "vpn/client/known_hosts.hpp"

#include "vpn/keyfile.hpp"
#include "vpn/values.hpp"

#include <utility>

namespace vpn::client
{

HostKeyCheck check_host_key(const std::optional<crypto::PublicKey>& known,
                            const crypto::PublicKey& presented) noexcept
{
	if (!known)
	{
		return HostKeyCheck::unknown;
	}
	return (*known == presented) ? HostKeyCheck::matches : HostKeyCheck::changed;
}

std::string host_key_changed_text(const TunConfig::Ip4& server, const crypto::PublicKey& known,
                                  const crypto::PublicKey& presented)
{
	return "HOST KEY CHANGED for " + values::to_text(server) + ": known " +
	       keyfile::fingerprint(known) + ", presented " + keyfile::fingerprint(presented);
}

KnownHostsStore::KnownHostsStore(std::string path) : path_(std::move(path))
{
}

Err KnownHostsStore::lookup(const TunConfig::Ip4& server,
                            std::optional<crypto::PublicKey>& key) const
{
	return keyfile::find_known_host(path_, values::to_text(server), key);
}

Err KnownHostsStore::accept(const TunConfig::Ip4& server, const crypto::PublicKey& key)
{
	std::optional<crypto::PublicKey> known;

	if (const Err err = lookup(server, known); Err::ok != err)
	{
		return err;
	}
	switch (check_host_key(known, key))
	{
	case HostKeyCheck::matches:
		return Err::ok;
	case HostKeyCheck::changed:
		return Err::busy;
	case HostKeyCheck::unknown:
		break;
	}
	return keyfile::put_known_host(path_, { values::to_text(server), key });
}

const std::string& KnownHostsStore::path() const noexcept
{
	return path_;
}

} // namespace vpn::client
