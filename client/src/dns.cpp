#include "vpn/client/dns.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/values.hpp"

#include <cerrno>
#include <cstring>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace vpn::client
{

namespace
{

constexpr std::size_t MAX_RESOLV_CONF = std::size_t{ 64 } * 1024;
constexpr mode_t RESOLV_MODE = 0644;
constexpr std::string_view SECTION = "dns";

Err io_error(std::string& error, const std::string& what)
{
	error = what + ": " + std::strerror(errno);
	return Err::io;
}

/** @brief Removes a file. A missing one is fine. */
bool remove_file(const std::string& path)
{
	return 0 == ::unlink(path.c_str()) || ENOENT == errno;
}

} // namespace

std::string resolv_conf_text(std::span<const TunConfig::Ip4> servers)
{
	std::string text = "# written by vpn-client, restored when it stops\n";

	for (const TunConfig::Ip4& server : servers)
	{
		text += "nameserver " + values::to_text(server) + "\n";
	}
	return text;
}

ResolvConfDns::ResolvConfDns(std::string resolv_conf, std::string backup)
    : resolv_conf_(std::move(resolv_conf)), backup_(std::move(backup))
{
}

Err ResolvConfDns::apply(std::span<const TunConfig::Ip4> servers, os::StateFile& state,
                         std::string& error)
{
	if (servers.empty())
	{
		error = "no DNS servers";
		return Err::invalid;
	}
	if (!state.get(SECTION, "mode"))
	{
		if (const Err err = save_original(state, error); Err::ok != err)
		{
			return err;
		}
	}
	return replace(resolv_conf_text(servers), RESOLV_MODE, error);
}

/** @brief Records how to restore resolv.conf, then keeps a copy if it's a file. */
Err ResolvConfDns::save_original(os::StateFile& state, std::string& error)
{
	struct stat info = {};

	if (0 != ::lstat(resolv_conf_.c_str(), &info))
	{
		return io_error(error, resolv_conf_);
	}
	if (S_ISLNK(info.st_mode))
	{
		std::vector<char> target(PATH_MAX + 1, '\0');
		const ssize_t size = ::readlink(resolv_conf_.c_str(), target.data(), PATH_MAX);

		if (0 >= size)
		{
			return io_error(error, resolv_conf_);
		}
		if (Err::ok != state.record(SECTION, "symlink_target",
		                            std::string_view(target.data(), static_cast<std::size_t>(size))) ||
		    Err::ok != state.record(SECTION, "mode", "symlink"))
		{
			error = "can't record the resolv.conf link in the state file";
			return Err::io;
		}
		return Err::ok;
	}
	if (!S_ISREG(info.st_mode))
	{
		error = resolv_conf_ + ": not a file or a link";
		return Err::io;
	}
	// An old backup must not be restored over this run's resolv.conf.
	if (!remove_file(backup_))
	{
		return io_error(error, backup_);
	}
	if (Err::ok != state.record(SECTION, "backup", backup_) ||
	    Err::ok != state.record(SECTION, "mode", "file"))
	{
		error = "can't record the resolv.conf backup in the state file";
		return Err::io;
	}
	std::string original;

	if (Err::ok != file::read(resolv_conf_, MAX_RESOLV_CONF, original) ||
	    Err::ok != file::write(backup_, original, info.st_mode & 0777U))
	{
		error = "can't copy " + resolv_conf_ + " to " + backup_;
		return Err::io;
	}
	return Err::ok;
}

/**
 * @brief Replaces resolv.conf in one step. The new file is renamed over the path itself, so a link
 *        is replaced, not followed: systemd-resolved's own file stays as it is.
 */
Err ResolvConfDns::replace(const std::string& text, mode_t mode, std::string& error) const
{
	const std::string temporary = resolv_conf_ + ".vpn-new";

	if (!remove_file(temporary) || Err::ok != file::write(temporary, text, mode))
	{
		error = "can't write " + temporary;
		return Err::io;
	}
	if (0 != ::rename(temporary.c_str(), resolv_conf_.c_str()))
	{
		const Err err = io_error(error, resolv_conf_);

		(void)remove_file(temporary);
		return err;
	}
	return Err::ok;
}

/**
 * @brief Copies the backup back and deletes it. A rename would fail when the state folder and
 *        resolv.conf are on different filesystems, e.g. with a separate /var.
 */
Err ResolvConfDns::restore_file(const std::string& backup, std::string& error) const
{
	struct stat info = {};
	std::string original;

	if (0 != ::lstat(backup.c_str(), &info))
	{
		// No backup: the run stopped before it changed anything, or this was restored already.
		return (ENOENT == errno) ? Err::ok : io_error(error, backup);
	}
	if (Err::ok != file::read(backup, MAX_RESOLV_CONF, original))
	{
		error = "can't read " + backup;
		return Err::io;
	}
	if (const Err err = replace(original, info.st_mode & 0777U, error); Err::ok != err)
	{
		return err;
	}
	(void)remove_file(backup); // one that stays is harmless: the next run replaces it
	return Err::ok;
}

Err ResolvConfDns::restore(const os::StateFile& state, std::string& error)
{
	const std::string mode = state.get(SECTION, "mode").value_or("none");

	if ("none" == mode)
	{
		return Err::ok;
	}
	if ("file" == mode)
	{
		return restore_file(state.get(SECTION, "backup").value_or(backup_), error);
	}
	if ("symlink" == mode)
	{
		const std::string target = state.get(SECTION, "symlink_target").value_or("");
		const std::string temporary = resolv_conf_ + ".vpn-new";

		if (target.empty())
		{
			error = "the state file has no symlink_target for resolv.conf";
			return Err::io;
		}
		if (!remove_file(temporary) ||
		    0 != ::symlink(target.c_str(), temporary.c_str()) ||
		    0 != ::rename(temporary.c_str(), resolv_conf_.c_str()))
		{
			const Err err = io_error(error, "restore the link " + resolv_conf_);

			(void)remove_file(temporary);
			return err;
		}
		return Err::ok;
	}
	error = "unknown dns mode in the state file: " + mode;
	return Err::io;
}

} // namespace vpn::client
