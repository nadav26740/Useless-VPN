#include "commands.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/bundle.hpp"
#include "vpn/ini.hpp"
#include "vpn/keyfile.hpp"

#include <filesystem>
#include <iostream>
#include <optional>
#include <string>

namespace vpnctl
{

namespace
{

constexpr std::string_view DEFAULT_DIR = "/etc/vpnclient";
constexpr std::string_view IN_THE_WAY = "already exists, use --force to replace it";

struct Options
{
	std::string bundle;
	std::filesystem::path dir = DEFAULT_DIR;
	bool force = false;
};

/** @brief Reads the arguments. @return false when they are wrong. */
bool parse_args(Args args, Options& out)
{
	for (std::size_t i = 0; args.size() > i; ++i)
	{
		if ("--force" == args[i])
		{
			out.force = true;
		}
		else if ("--dir" == args[i])
		{
			++i;
			if (args.size() <= i || args[i].empty() || args[i].starts_with('-'))
			{
				return false;
			}
			out.dir = args[i];
		}
		else if (out.bundle.empty() && !args[i].starts_with('-'))
		{
			out.bundle = args[i];
		}
		else
		{
			return false;
		}
	}
	return !out.bundle.empty();
}

/**
 * @brief Points the bundle's client.conf at the folder the key and known_hosts go to. Every other
 *        line, comments included, stays as the server wrote it.
 * @param text The bundle's client.conf.
 * @param dir Absolute folder.
 * @param out Receives the new client.conf.
 * @return false when the config can't be parsed or the folder can't be written into it.
 */
bool point_at(std::string_view text, const std::filesystem::path& dir, std::string& out)
{
	vpn::ini::Document conf;

	if (vpn::Err::ok != conf.parse(text) ||
	    vpn::Err::ok != conf.set("paths", "client_key", (dir / "client_key").string()) ||
	    vpn::Err::ok != conf.set("paths", "known_hosts", (dir / "known_hosts").string()))
	{
		return false;
	}
	out = conf.text();
	return true;
}

/** @brief Prints why the import stopped. @return EXIT_ERROR. */
int fail(Format format, const std::string& path, std::string_view reason)
{
	return vpnctl::fail(format, EXIT_ERROR, "import_failed", path + ": " + std::string(reason));
}

} // namespace

int import_bundle(Format format, Args args)
{
	Options options;
	vpn::bundle::Bundle bundle;
	std::optional<vpn::crypto::PublicKey> old_key;
	std::error_code error;
	std::string conf_text;

	if (!parse_args(args, options))
	{
		return usage(format);
	}
	// client.conf names these files, and the client runs from /, so the folder must be absolute.
	options.dir = std::filesystem::absolute(options.dir, error).lexically_normal();
	if (error)
	{
		return fail(format, options.dir, "can't find the folder");
	}
	const std::string key_path = options.dir / "client_key";
	const std::string hosts_path = options.dir / "known_hosts";
	const std::string conf_path = options.dir / "client.conf";

	// Everything that can refuse the import is checked before the first write.
	if (const vpn::Err err = vpn::bundle::load(options.bundle, bundle); vpn::Err::ok != err)
	{
		return fail(format, options.bundle,
		            vpn::Err::io == err ? "can't read the file" : "not a valid user bundle");
	}
	if (!point_at(bundle.client_conf, options.dir, conf_text))
	{
		return fail(format, options.bundle, "its client.conf can't name the folder " + options.dir.string());
	}
	if (const vpn::Err err = vpn::keyfile::find_known_host(hosts_path, bundle.server.ip, old_key);
	    vpn::Err::ok != err)
	{
		return fail(format, hosts_path, vpn::Err::io == err ? "can't read the file" : "has a bad line");
	}
	if (!options.force && std::filesystem::exists(std::filesystem::symlink_status(conf_path, error)))
	{
		return fail(format, conf_path, IN_THE_WAY);
	}
	if (const vpn::Err err = vpn::keyfile::check_secret_path(key_path, options.force);
	    vpn::Err::ok != err)
	{
		return fail(format, key_path, vpn::Err::busy == err      ? IN_THE_WAY
		                      : vpn::Err::invalid == err ? "isn't a regular file of this user"
		                                                 : "can't access the file");
	}

	std::filesystem::create_directories(options.dir, error);
	if (error)
	{
		return fail(format, options.dir, "can't create the folder");
	}
	// The key goes last: a replaced key is the only thing here that can't be made again.
	if (vpn::Err::ok != vpn::file::write(conf_path, conf_text, 0644))
	{
		return fail(format, conf_path, "can't write the file");
	}
	if (vpn::Err::ok != vpn::keyfile::put_known_host(hosts_path, bundle.server))
	{
		return fail(format, hosts_path, "can't write the file");
	}
	if (vpn::Err::ok != vpn::keyfile::save_seed(key_path, bundle.seed, options.force))
	{
		return fail(format, key_path, "can't write the file");
	}
	if (Format::json == format)
	{
		(void)print(vpn::json::Object().string("name", bundle.name).string("dir", options.dir.string()));
		return EXIT_OK;
	}
	std::cout << "imported " << bundle.name << " into " << options.dir.string() << "\n";
	return EXIT_OK;
}

} // namespace vpnctl
