#include "vpn/os/sysctl.hpp"

#include "vpn/atomic_file.hpp"
#include "vpn/unique_fd.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace vpn::os
{

namespace
{

constexpr std::size_t MAX_VALUE = 4096;

} // namespace

Sysctl::Sysctl(std::string root) : root_(std::move(root))
{
}

Err Sysctl::read(const std::string& name, std::string& value, std::string& error) const
{
	const std::string path = root_ + "/" + name;
	std::string text;

	if (const Err err = file::read(path, MAX_VALUE, text); Err::ok != err)
	{
		error = "can't read " + path;
		return err;
	}
	if (text.ends_with('\n'))
	{
		text.pop_back();
	}
	value = std::move(text);
	return Err::ok;
}

Err Sysctl::write(const std::string& name, const std::string& value, std::string& error) const
{
	const std::string path = root_ + "/" + name;
	const std::string line = value + "\n";
	const UniqueFd fd(::open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC));

	// The kernel takes each write as a complete value, so a short write can't be continued.
	if (!fd || static_cast<ssize_t>(line.size()) != ::write(fd.get(), line.data(), line.size()))
	{
		error = "can't write " + path + ": " + std::strerror(errno);
		return Err::io;
	}
	return Err::ok;
}

} // namespace vpn::os
