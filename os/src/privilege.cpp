#include "vpn/os/privilege.hpp"

#include "vpn/atomic_file.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <grp.h>
#include <linux/capability.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace vpn::os
{

namespace
{

constexpr std::uint32_t NET_ADMIN = 1U << CAP_NET_ADMIN;
constexpr std::uint32_t KEPT_CAPS = NET_ADMIN | (1U << CAP_NET_BIND_SERVICE);
constexpr std::size_t MAX_STATUS = 65536;

using CapData = std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3>;

/** @brief Finds a user. @return 0, or an errno value. ENOENT means there is no such user. */
int find_user(const std::string& name, uid_t& uid, gid_t& gid)
{
	std::vector<char> buffer(1024);
	struct passwd entry = {};
	struct passwd* found = nullptr;
	int code = ::getpwnam_r(name.c_str(), &entry, buffer.data(), buffer.size(), &found);

	while (ERANGE == code)
	{
		buffer.resize(buffer.size() * 2);
		code = ::getpwnam_r(name.c_str(), &entry, buffer.data(), buffer.size(), &found);
	}
	if (nullptr == found)
	{
		return (0 == code) ? ENOENT : code;
	}
	uid = entry.pw_uid;
	gid = entry.pw_gid;
	return 0;
}

/** @brief Tells whether any user or group ID of the process is still root's. */
bool has_root_id() noexcept
{
	std::array<uid_t, 3> uids{};
	std::array<gid_t, 3> gids{};

	return 0 != ::getresuid(&uids[0], &uids[1], &uids[2]) ||
	       0 != ::getresgid(&gids[0], &gids[1], &gids[2]) ||
	       uids.end() != std::ranges::find(uids, 0U) || gids.end() != std::ranges::find(gids, 0U);
}

/** @brief Reduces the capabilities of this thread to KEPT_CAPS. */
bool limit_capabilities() noexcept
{
	__user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
	CapData data{};

	data[0].effective = KEPT_CAPS;
	data[0].permitted = KEPT_CAPS;
	return 0 == ::syscall(SYS_capset, &header, data.data());
}

/** @brief Asks the kernel whether the effective capabilities are exactly KEPT_CAPS. */
bool capabilities_are_limited()
{
	std::array<char, 32> wanted{};
	std::string status;

	(void)std::snprintf(wanted.data(), wanted.size(), "\nCapEff:\t%016x\n", KEPT_CAPS);
	return Err::ok == file::read("/proc/self/status", MAX_STATUS, status) &&
	       std::string::npos != status.find(wanted.data());
}

} // namespace

bool has_net_admin() noexcept
{
	__user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
	CapData data{};

	return 0 == ::geteuid() || (0 == ::syscall(SYS_capget, &header, data.data()) &&
	                            0 != (data[0].effective & NET_ADMIN));
}

Err drop_privileges(const std::string& user, std::string& error)
{
	uid_t uid = 0;
	gid_t gid = 0;
	const int code = find_user(user, uid, gid);
	const auto fail = [&error](const char* step)
	{
		error = std::string("can't drop privileges: ") + step + ": " + std::strerror(errno);
		return Err::io;
	};

	if (ENOENT == code)
	{
		error = "no such user: " + user;
		return Err::invalid;
	}
	if (0 != code)
	{
		error = "can't look up user " + user + ": " + std::strerror(code);
		return Err::io;
	}
	if (0 != ::prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0))
	{
		return fail("keep capabilities");
	}
	if (0 != ::setgroups(1, &gid) || 0 != ::setgid(gid) || 0 != ::setuid(uid))
	{
		return fail("change user");
	}
	if (has_root_id())
	{
		error = "can't drop privileges: " + user + " has root's user or group ID";
		return Err::io;
	}
	if (!limit_capabilities())
	{
		return fail("limit capabilities");
	}
	if (0 != ::prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) || 0 != ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
	{
		return fail("lock privileges");
	}
	if (!capabilities_are_limited())
	{
		error = "can't drop privileges: the kernel reports other capabilities than requested";
		return Err::io;
	}
	return Err::ok;
}

} // namespace vpn::os
