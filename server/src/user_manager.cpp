#include "vpn/server/user_manager.hpp"

#include "vpn/bundle.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/values.hpp"

#include <cerrno>
#include <cstring>
#include <format>
#include <sys/stat.h>
#include <unistd.h>

namespace vpn::server
{

namespace
{

std::string errno_text(std::string_view what)
{
	return std::string(what) + ": " + std::strerror(errno);
}

std::string ip_or_none(const std::optional<TunConfig::Ip4>& ip)
{
	return ip ? values::to_text(*ip) : "none";
}

} // namespace

UserManager::UserManager(const ServerSettings& settings, const crypto::PublicKey& host_key)
    : settings_(settings), host_key_(host_key), users_(settings.subnet)
{
}

Err UserManager::load(FileError& error)
{
	AuthorizedClients loaded(settings_.subnet);
	const Err err = loaded.load(settings_.authorized_clients, error);

	if (Err::ok == err)
	{
		users_ = std::move(loaded);
	}
	return err;
}

std::string UserManager::bundle_path(std::string_view name) const
{
	return std::format("{}/{}.bundle", settings_.users_dir, name);
}

Err UserManager::create_user(std::string_view name, std::chrono::system_clock::time_point now,
                             CreatedUser& out, std::string& reason)
{
	const std::string server_ip = values::to_text(settings_.public_address);
	const std::string path = bundle_path(name);
	bundle::Bundle bundle;
	AuthorizedClient client{ std::string(name), {}, std::nullopt };

	if (!bundle::valid_name(name))
	{
		return Err::invalid;
	}
	if (users_.find(name))
	{
		return Err::busy;
	}
	if (Err::ok != crypto::random_bytes(bundle.seed.span()) ||
	    Err::ok != crypto::ed25519_public(bundle.seed, client.key))
	{
		return Err::crypto;
	}
	bundle.name = name;
	bundle.created = bundle::format_time(now);
	bundle.server = { server_ip, host_key_ };
	bundle.client_conf =
	    bundle::make_client_conf(server_ip, settings_.tcp_port, settings_.udp_port);

	AuthorizedClients changed = users_;
	if (Err::ok != changed.add(client))
	{
		return Err::busy; // another user has the same key, which a new random key never does
	}
	if (0 != ::mkdir(settings_.users_dir.c_str(), 0700) && EEXIST != errno)
	{
		reason = errno_text(settings_.users_dir);
		return Err::io;
	}
	if (Err::ok != bundle::save(path, bundle))
	{
		reason = "can't write " + path;
		return Err::io;
	}
	if (Err::ok != changed.save(settings_.authorized_clients))
	{
		::unlink(path.c_str());
		reason = "can't write " + settings_.authorized_clients;
		return Err::io;
	}
	users_ = std::move(changed);
	out = { path, keyfile::fingerprint(client.key) };
	return Err::ok;
}

Err UserManager::delete_user(std::string_view name, std::string& reason)
{
	AuthorizedClients changed = users_;
	const std::string path = bundle_path(name);

	if (!changed.remove(name))
	{
		return Err::invalid;
	}
	if (Err::ok != changed.save(settings_.authorized_clients))
	{
		reason = "can't write " + settings_.authorized_clients;
		return Err::io;
	}
	users_ = std::move(changed);
	if (0 != ::unlink(path.c_str()) && ENOENT != errno)
	{
		reason = errno_text(path); // the user is gone, but the admin should delete the bundle
		return Err::io;
	}
	return Err::ok;
}

std::vector<std::string> UserManager::list_rows(const OnlineLookup& online) const
{
	std::vector<std::string> rows;

	for (const AuthorizedClient& client : users_.clients())
	{
		const std::optional<TunConfig::Ip4> tun_ip = online(client.key);

		rows.push_back(std::format("name={} fp={} pinned={} online={} tun_ip={}", client.name,
		                           keyfile::fingerprint(client.key), ip_or_none(client.pinned_ip),
		                           tun_ip ? "yes" : "no", ip_or_none(tun_ip)));
	}
	return rows;
}

std::vector<AuthorizedClient> UserManager::clients() const
{
	return users_.clients();
}

std::size_t UserManager::size() const
{
	return users_.clients().size();
}

} // namespace vpn::server
