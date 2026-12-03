/**
 * @file unique_fd.hpp
 * @brief Owner of a file descriptor.
 */
#ifndef VPN_UNIQUE_FD_HPP
#define VPN_UNIQUE_FD_HPP

#include <unistd.h>
#include <utility>

namespace vpn
{

/** Closes its file descriptor on destruction. Move-only. */
class UniqueFd
{
public:
	UniqueFd() noexcept = default;

	/** @brief Takes ownership. @param fd Descriptor. A negative value means "none". */
	explicit UniqueFd(int fd) noexcept : fd_(fd)
	{
	}

	~UniqueFd()
	{
		reset();
	}

	UniqueFd(const UniqueFd&) = delete;
	UniqueFd& operator=(const UniqueFd&) = delete;

	UniqueFd(UniqueFd&& other) noexcept : fd_(other.release())
	{
	}

	UniqueFd& operator=(UniqueFd&& other) noexcept
	{
		if (this != &other)
		{
			reset(other.release());
		}
		return *this;
	}

	/** @return The descriptor, or -1. */
	[[nodiscard]] int get() const noexcept
	{
		return fd_;
	}

	/** @return true when it owns a descriptor. */
	[[nodiscard]] explicit operator bool() const noexcept
	{
		return 0 <= fd_;
	}

	/** @brief Gives up ownership without closing. @return The descriptor, or -1. */
	[[nodiscard]] int release() noexcept
	{
		return std::exchange(fd_, -1);
	}

	/** @brief Closes the current descriptor. @param fd The next one to own, or -1. */
	void reset(int fd = -1) noexcept
	{
		const int old = std::exchange(fd_, fd);

		if (0 <= old)
		{
			::close(old);
		}
	}

private:
	int fd_ = -1;
};

} // namespace vpn

#endif // VPN_UNIQUE_FD_HPP
