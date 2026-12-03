/**
 * @file log.hpp
 * @brief The logger. One line per message: `<ISO-8601 UTC time> <thread> <level> <message>`.
 *
 * Never log keys, secrets or packet contents.
 */
#ifndef VPN_LOG_HPP
#define VPN_LOG_HPP

#include "vpn/error.hpp"
#include "vpn/unique_fd.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <format>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace vpn
{

/** From most to least important. */
enum class LogLevel
{
	error,
	warn,
	info,
	debug
};

/** @brief The level's name in config files and log lines, e.g. "warn". */
const char* to_string(LogLevel level) noexcept;

/**
 * @brief Reads a level name.
 * @param name "error", "warn", "info" or "debug".
 * @return The level, or nothing for any other text.
 */
std::optional<LogLevel> parse_log_level(std::string_view name) noexcept;

/**
 * @brief Names the calling thread in log lines. Call once, when the thread starts.
 * @param name Short name without spaces, e.g. "net". Cut after 15 characters. A thread that never
 *        called this is logged as "?".
 */
void set_thread_name(std::string_view name) noexcept;

/** What other code logs to. Every function may be called from any thread and never throws. */
class Logger
{
public:
	/** Longer messages are cut. */
	static constexpr std::size_t MAX_MESSAGE = 1024;

	Logger() = default;
	virtual ~Logger() = default;
	Logger(const Logger&) = delete;
	Logger& operator=(const Logger&) = delete;

	/** @brief True when messages of this level are written. */
	[[nodiscard]] virtual bool enabled(LogLevel level) const noexcept = 0;

	/**
	 * @brief Writes a finished message, if its level is enabled.
	 * @param level Level of the message.
	 * @param message One line of text.
	 */
	virtual void write(LogLevel level, std::string_view message) noexcept = 0;

	/**
	 * @brief Formats a message and writes it, if its level is enabled.
	 * @param level Level of the message.
	 * @param format Format string, as for std::format.
	 * @param args Its arguments.
	 */
	template <class... Args>
	void log(LogLevel level, std::format_string<Args...> format, Args&&... args) noexcept
	{
		if (!enabled(level))
		{
			return;
		}
		try
		{
			std::array<char, MAX_MESSAGE> text{};
			const char* const end =
			    std::format_to_n(text.data(), text.size(), format, std::forward<Args>(args)...).out;

			write(level, std::string_view(text.data(), end));
		}
		catch (...)
		{
			write(level, "(a log message could not be formatted)");
		}
	}

	/** @brief Logs at level error. See log(). */
	template <class... Args>
	void error(std::format_string<Args...> format, Args&&... args) noexcept
	{
		log(LogLevel::error, format, std::forward<Args>(args)...);
	}

	/** @brief Logs at level warn. See log(). */
	template <class... Args>
	void warn(std::format_string<Args...> format, Args&&... args) noexcept
	{
		log(LogLevel::warn, format, std::forward<Args>(args)...);
	}

	/** @brief Logs at level info. See log(). */
	template <class... Args>
	void info(std::format_string<Args...> format, Args&&... args) noexcept
	{
		log(LogLevel::info, format, std::forward<Args>(args)...);
	}

	/** @brief Logs at level debug. See log(). */
	template <class... Args>
	void debug(std::format_string<Args...> format, Args&&... args) noexcept
	{
		log(LogLevel::debug, format, std::forward<Args>(args)...);
	}
};

/** Logs to stderr or to a file. Level and file can change at any time, from any thread. */
class FileLogger final : public Logger
{
public:
	/** @brief Creates a logger that writes to stderr. */
	explicit FileLogger(LogLevel level = LogLevel::info) noexcept;

	/** @brief From now on, writes this level and the more important ones. */
	void set_level(LogLevel level) noexcept;

	/**
	 * @brief From now on, appends to another file. Call it with the same path after log rotation.
	 * @param path File, created with mode 0640 when missing. Empty means stderr.
	 * @return Err::ok, or Err::io when the file can't be opened. Then nothing changes.
	 */
	Err set_file(const std::string& path) noexcept;

	[[nodiscard]] bool enabled(LogLevel level) const noexcept override;
	void write(LogLevel level, std::string_view message) noexcept override;

private:
	std::atomic<LogLevel> level_;
	std::mutex mutex_; // guards file_ and keeps lines whole
	UniqueFd file_;    // none means stderr
};

} // namespace vpn

#endif // VPN_LOG_HPP
