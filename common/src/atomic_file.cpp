#include "vpn/atomic_file.hpp"

#include "vpn/secret.hpp"
#include "vpn/unique_fd.hpp"

#include <array>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <span>
#include <sys/stat.h>
#include <unistd.h>

namespace vpn::file
{

namespace
{

constexpr int MAX_LINKS = 40; // like the kernel's limit

/** Deletes a temporary file unless it was renamed into place. */
class TempGuard
{
public:
	explicit TempGuard(const std::string& path) noexcept : path_(path)
	{
	}

	~TempGuard()
	{
		if (!kept_)
		{
			::unlink(path_.c_str());
		}
	}

	TempGuard(const TempGuard&) = delete;
	TempGuard& operator=(const TempGuard&) = delete;

	void keep() noexcept
	{
		kept_ = true;
	}

private:
	const std::string& path_;
	bool kept_ = false;
};

/** @brief Writes everything, retrying after interrupts and short writes. */
bool write_all(int fd, std::string_view data) noexcept
{
	while (!data.empty())
	{
		const ssize_t n = ::write(fd, data.data(), data.size());

		if (0 <= n)
		{
			data.remove_prefix(static_cast<std::size_t>(n));
		}
		else if (EINTR != errno)
		{
			return false;
		}
	}
	return true;
}

/** @brief Syncs the folder that holds path, so the rename survives a power cut (best effort). */
void sync_folder(const std::string& path)
{
	std::string folder = std::filesystem::path(path).parent_path().string();

	if (folder.empty())
	{
		folder = ".";
	}
	const UniqueFd fd(::open(folder.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	if (fd)
	{
		(void)::fsync(fd.get());
	}
}

} // namespace

Err read(const std::string& path, std::size_t max_len, std::string& out)
{
	std::array<char, 4096> chunk{};
	std::string data;
	struct stat info = {};
	ssize_t n = 0;

	const UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
	if (!fd || 0 != ::fstat(fd.get(), &info) || !S_ISREG(info.st_mode))
	{
		return Err::io;
	}
	// Reserving up front avoids reallocations that would leave copies of a secret behind.
	data.reserve(static_cast<std::size_t>(info.st_size) < max_len
	                 ? static_cast<std::size_t>(info.st_size)
	                 : max_len);
	do
	{
		n = ::read(fd.get(), chunk.data(), chunk.size());
		if (0 < n)
		{
			data.append(chunk.data(), static_cast<std::size_t>(n));
		}
	} while ((0 < n && max_len >= data.size()) || (0 > n && EINTR == errno));
	OPENSSL_cleanse(chunk.data(), chunk.size());
	if (0 != n || max_len < data.size())
	{
		wipe(data);
		return Err::io;
	}
	out = std::move(data);
	return Err::ok;
}

Err write(const std::string& path, std::string_view data, mode_t mode)
{
	std::error_code error;
	std::string target = path;
	struct stat old = {};

	// Followed by hand, because the file that the last link names may not exist yet.
	for (int links = 0; std::filesystem::is_symlink(target, error); ++links)
	{
		const std::filesystem::path next = std::filesystem::read_symlink(target, error);

		if (error || MAX_LINKS <= links)
		{
			return Err::io;
		}
		target = (std::filesystem::path(target).parent_path() / next).string();
	}
	const bool exists = 0 == ::stat(target.c_str(), &old);
	std::string temp = target + ".XXXXXX";
	UniqueFd fd(::mkostemp(temp.data(), O_CLOEXEC));
	if (!fd)
	{
		return Err::io;
	}
	TempGuard guard(temp);
	if (exists && 0 == ::geteuid() && 0 != ::fchown(fd.get(), old.st_uid, old.st_gid))
	{
		return Err::io;
	}
	if (0 != ::fchmod(fd.get(), mode) || !write_all(fd.get(), data) || 0 != ::fsync(fd.get()) ||
	    0 != ::close(fd.release()) || 0 != ::rename(temp.c_str(), target.c_str()))
	{
		return Err::io;
	}
	guard.keep();
	sync_folder(target);
	return Err::ok;
}

} // namespace vpn::file
