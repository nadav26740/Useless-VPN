/**
 * @file ini.hpp
 * @brief INI parser and line-preserving writer: SRD/docs/04-config-and-control.md §1.
 *
 * `[section]` headers and `key = value` entries, with blanks around names and values trimmed. A
 * comment starts with ';' or '#', on its own line or after a blank. Names use [A-Za-z0-9_.-].
 */
#ifndef VPN_INI_HPP
#define VPN_INI_HPP

#include "vpn/error.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::ini
{

inline constexpr std::size_t MAX_FILE_SIZE = std::size_t{ 1024 } * 1024;

/** A parsed line. Without a section and a key, it is blank or a comment. */
struct Line
{
	std::string_view section;    /**< Set for a `[section]` header. */
	std::string_view key;        /**< Set for an entry. */
	std::size_t value_begin = 0; /**< Where an entry's value is inside the line. */
	std::size_t value_end = 0;
};

/**
 * @brief Parses a single line.
 * @param raw The line, with or without its newline. The result points into it.
 * @return The parts of the line, or nothing for a syntax error.
 */
std::optional<Line> parse_line(std::string_view raw) noexcept;

/** @brief True for a usable section or key name. */
bool valid_name(std::string_view name) noexcept;

/** @brief True for a value that reads back unchanged, e.g. not one that looks like a comment. */
bool valid_value(std::string_view value) noexcept;

/**
 * @brief Reads a boolean.
 * @param value true, false, on, off, 1 or 0.
 * @return The boolean, or nothing for any other text.
 */
std::optional<bool> parse_bool(std::string_view value) noexcept;

struct Entry
{
	std::string section;
	std::string key;
	std::string value;
	std::size_t line = 0; /**< Line number, from 1. */
};

/** A whole INI file. Changing a value keeps every other byte of it. */
class Document
{
public:
	/**
	 * @brief Replaces the document with parsed text. Unknown sections and keys are accepted, so the
	 *        caller checks entries().
	 * @param text INI text.
	 * @param error_line Receives the line number when the text is wrong. May be nullptr.
	 * @return Err::ok, or Err::protocol for a syntax error, an entry before the first section, or a
	 *         duplicate section or key. Then the document is unchanged.
	 */
	Err parse(std::string_view text, std::size_t* error_line = nullptr);

	/**
	 * @brief Replaces the document with a file.
	 * @param path File of at most MAX_FILE_SIZE bytes.
	 * @param error_line As for parse(). 0 when the file can't be read.
	 * @return Err::io when the file can't be read, otherwise as parse().
	 */
	Err load(const std::string& path, std::size_t* error_line = nullptr);

	/**
	 * @brief Looks up a value.
	 * @param section Section name.
	 * @param key Key name.
	 * @return The value, or nothing when the key is missing.
	 */
	[[nodiscard]] std::optional<std::string> get(std::string_view section,
	                                             std::string_view key) const;

	/** @brief Every entry, in file order. */
	[[nodiscard]] std::vector<Entry> entries() const;

	/**
	 * @brief Sets a value and keeps the rest of its line. A missing key is added at the end of its
	 *        section, a missing section at the end of the file. Running out of memory throws and
	 *        leaves the document unchanged.
	 * @param section Section name.
	 * @param key Key name.
	 * @param value New value. See valid_value().
	 * @return Err::ok, or Err::invalid for a bad name or value.
	 */
	Err set(std::string_view section, std::string_view key, std::string_view value);

	/** @brief The document as text. */
	[[nodiscard]] std::string text() const;

	/**
	 * @brief Writes the document to a file in one step. An existing file keeps its permissions, a
	 *        new one gets 0644.
	 * @param path File path.
	 * @return Err::ok, or Err::io. Then the old file is unchanged.
	 */
	Err save(const std::string& path) const;

private:
	struct StoredLine
	{
		std::string raw;     // with its newline
		std::string section; // empty for blank lines and comments
		std::string key;     // empty for headers too
	};

	std::vector<StoredLine> lines_;
};

} // namespace vpn::ini

#endif // VPN_INI_HPP
