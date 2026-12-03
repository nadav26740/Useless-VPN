#include "vpn/log.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <unistd.h>

namespace vpn
{

namespace
{

constexpr std::array LEVELS{ LogLevel::error, LogLevel::warn, LogLevel::info, LogLevel::debug };

/** Room for the time, the thread name and the level in front of a message. */
constexpr std::size_t MAX_PREFIX = 64;

/** Not the kernel's thread name: on the main thread, that is also the name `pkill` looks for. */
thread_local std::array<char, 16> thread_name{ "?" };

/** @brief True for bytes that could break a line, or control the terminal that shows it. */
bool is_control(char c) noexcept
{
	const auto byte = static_cast<unsigned char>(c);

	return 0x20 > byte || 0x7F == byte;
}

/** @brief Writes everything. Errors are ignored, because there is nowhere left to report them. */
void write_all(int fd, std::string_view data) noexcept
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
			return;
		}
	}
}

} // namespace

const char* to_string(LogLevel level) noexcept
{
	switch (level)
	{
	case LogLevel::error:
		return "error";
	case LogLevel::warn:
		return "warn";
	case LogLevel::info:
		return "info";
	case LogLevel::debug:
		return "debug";
	}
	return "unknown";
}

std::optional<LogLevel> parse_log_level(std::string_view name) noexcept
{
	for (const LogLevel level : LEVELS)
	{
		if (to_string(level) == name)
		{
			return level;
		}
	}
	return std::nullopt;
}

void set_thread_name(std::string_view name) noexcept
{
	thread_name.fill('\0');
	name.copy(thread_name.data(), thread_name.size() - 1);
}

FileLogger::FileLogger(LogLevel level) noexcept : level_(level)
{
}

void FileLogger::set_level(LogLevel level) noexcept
{
	level_ = level;
}

Err FileLogger::set_file(const std::string& path) noexcept
{
	UniqueFd file;

	if (!path.empty())
	{
		file.reset(::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640));
		if (!file)
		{
			return Err::io;
		}
	}
	const std::lock_guard lock(mutex_);
	file_ = std::move(file);
	return Err::ok;
}

bool FileLogger::enabled(LogLevel level) const noexcept
{
	return level <= level_;
}

void FileLogger::write(LogLevel level, std::string_view message) noexcept
{
	std::array<char, MAX_PREFIX + MAX_MESSAGE + 1> line{};
	char* end = line.data();

	if (!enabled(level))
	{
		return;
	}
	message = message.substr(0, MAX_MESSAGE);
	try
	{
		const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());

		end = std::format_to_n(line.data(), line.size() - 1, "{:%FT%TZ} {} {} {}", now,
		                       thread_name.data(), to_string(level), message)
		          .out;
	}
	catch (...)
	{
		// Formatting the time may run out of memory. The message matters more.
		end = std::ranges::copy(message, line.data()).out;
	}
	std::replace_if(line.data(), end, is_control, ' ');
	*end++ = '\n';

	const std::lock_guard lock(mutex_);
	write_all(file_ ? file_.get() : STDERR_FILENO, std::string_view(line.data(), end));
}

} // namespace vpn
