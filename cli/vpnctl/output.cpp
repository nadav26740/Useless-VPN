#include "output.hpp"

#include "commands.hpp"

#include <cerrno>
#include <iostream>
#include <string_view>

namespace vpnctl
{

bool print(const vpn::json::Object& object)
{
	std::cout << object.text() << '\n' << std::flush;
	return static_cast<bool>(std::cout);
}

int fail(Format format, int exit_code, std::string_view code, std::string_view text)
{
	if (Format::json == format)
	{
		(void)print(vpn::json::Object().string("error", code).string("text", text));
	}
	else
	{
		std::cerr << "vpnctl: " << text << '\n';
	}
	return exit_code;
}

int refused(Format format, std::string_view reply_text)
{
	if (Format::text == format)
	{
		return fail(format, EXIT_ERROR, {}, reply_text);
	}
	const std::size_t space = reply_text.find(' ');
	const std::string_view code = reply_text.substr(0, space);
	const std::string_view text =
	    (std::string_view::npos == space) ? std::string_view() : reply_text.substr(space + 1);

	return fail(format, EXIT_ERROR, code, text);
}

int unreachable(Format format, vpn::Err err, const cli::Failure& failure)
{
	return fail(format, EXIT_USAGE, unreachable_code(err, failure.sys_errno), failure.text);
}

std::string_view unreachable_code(vpn::Err err, int sys_errno) noexcept
{
	if (vpn::Err::invalid == err)
	{
		return CODE_USAGE;
	}
	switch (sys_errno)
	{
	case EACCES:
	case EPERM:
		return CODE_NO_ACCESS;
	case ENOENT:
	case ECONNREFUSED:
		return CODE_NOT_RUNNING;
	default:
		return CODE_IO;
	}
}

} // namespace vpnctl
