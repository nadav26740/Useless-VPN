/**
 * @file line_proto.hpp
 * @brief The text lines of the client control socket and the server admin socket
 *        (SRD/docs/04-config-and-control.md §4, SRD/docs/10-server-config-and-admin.md §6).
 *
 * A line ends in '\n' and its fields are separated by spaces. Replies start with OK, ERR or ROW,
 * and asynchronous lines start with EVENT.
 */
#ifndef VPN_LINE_PROTO_HPP
#define VPN_LINE_PROTO_HPP

#include "vpn/error.hpp"

#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::line
{

inline constexpr std::size_t MAX_LEN = 1024; /**< Longest line, including its '\n'. */

/** The first field of a line. */
enum class Kind
{
	ok,
	err,
	row,
	event
};

/**
 * Cuts received bytes into lines.
 *
 * @code
 * while (Err::again == reader.next(text))
 * {
 *     const std::span<char> space = reader.space();
 *     reader.commit(read(fd, space.data(), space.size())); // check for errors first
 * }
 * @endcode
 */
class Reader
{
public:
	/**
	 * @brief Gives the free part of the buffer, to read into. Invalidates the line from next().
	 * @return The free part. Never empty after next() has returned Err::again.
	 */
	[[nodiscard]] std::span<char> space() noexcept;

	/**
	 * @brief Adds bytes that were written into space() to the received bytes.
	 * @param size Number of bytes. At most the size of space() is used.
	 */
	void commit(std::size_t size) noexcept;

	/**
	 * @brief Takes the next complete line.
	 * @param text Receives the line without its "\n" or "\r\n". Valid until space() is called.
	 * @return Err::ok, Err::again when no complete line has arrived yet, or Err::protocol when the
	 *         next line is longer than MAX_LEN. The reader can't continue after that.
	 */
	Err next(std::string_view& text) noexcept;

private:
	std::array<char, 4 * MAX_LEN> buffer_{};
	std::size_t start_ = 0; // first byte not returned yet
	std::size_t end_ = 0;   // end of the received bytes
};

/**
 * @brief Splits a line at its spaces. Several spaces count as one.
 * @param text Line without its '\n'.
 * @return Views into text. Empty when there are no fields.
 */
std::vector<std::string_view> split(std::string_view text);

/**
 * @brief Builds a line such as "ERR busy\n". Line breaks in the text become spaces.
 * @param kind First field.
 * @param text Rest of the line. May be empty.
 * @return The line with its '\n', or nothing when an OK or ROW line would be longer than MAX_LEN.
 *         ERR and EVENT lines end in free text, so they are cut to MAX_LEN instead.
 */
std::optional<std::string> format(Kind kind, std::string_view text = {});

/**
 * @brief Recognises the first field of a line.
 * @param text Line without its '\n'.
 * @return The kind, or nothing when it's none of them.
 */
std::optional<Kind> kind_of(std::string_view text) noexcept;

/**
 * @brief Returns what follows the first field.
 * @param text Line without its '\n'.
 * @return Everything after the first space. Empty when there is no space.
 */
std::string_view rest_of(std::string_view text) noexcept;

/**
 * @brief Reads the number of ROW lines that follow a list reply.
 * @param text Line without its '\n'.
 * @return n, or nothing when the line isn't exactly "OK count=<n>" with n up to 100000.
 */
std::optional<std::size_t> parse_count(std::string_view text) noexcept;

} // namespace vpn::line

#endif // VPN_LINE_PROTO_HPP
