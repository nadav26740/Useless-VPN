#include "vpn/ini.hpp"

#include "vpn/atomic_file.hpp"

#include <algorithm>
#include <format>
#include <set>
#include <sys/stat.h>
#include <utility>

namespace vpn::ini
{

namespace
{

constexpr std::string_view BLANKS = " \t\r\n";

bool is_blank(char c) noexcept
{
	return std::string_view::npos != BLANKS.find(c);
}

bool starts_comment(char c) noexcept
{
	return ';' == c || '#' == c;
}

bool is_name_char(char c) noexcept
{
	return ('a' <= c && 'z' >= c) || ('A' <= c && 'Z' >= c) || ('0' <= c && '9' >= c) ||
	       '_' == c || '.' == c || '-' == c;
}

std::string_view trim(std::string_view text) noexcept
{
	while (!text.empty() && is_blank(text.front()))
	{
		text.remove_prefix(1);
	}
	while (!text.empty() && is_blank(text.back()))
	{
		text.remove_suffix(1);
	}
	return text;
}

/** @brief Parses a trimmed line that starts with '['. */
std::optional<Line> parse_header(std::string_view text) noexcept
{
	const std::size_t close = text.find(']');
	Line line;

	if (std::string_view::npos == close)
	{
		return std::nullopt;
	}
	line.section = trim(text.substr(1, close - 1));
	const std::string_view rest = trim(text.substr(close + 1));
	if (!valid_name(line.section) || (!rest.empty() && !starts_comment(rest.front())))
	{
		return std::nullopt;
	}
	return line;
}

/** @brief Parses a whole line that must be `key = value`. */
std::optional<Line> parse_entry(std::string_view raw) noexcept
{
	const std::size_t equals = raw.find('=');
	Line line;

	if (std::string_view::npos == equals)
	{
		return std::nullopt;
	}
	line.key = trim(raw.substr(0, equals));
	if (!valid_name(line.key))
	{
		return std::nullopt;
	}
	std::size_t begin = std::min(raw.find_first_not_of(BLANKS, equals + 1), raw.size());
	std::size_t end = begin;
	while (raw.size() > end && !(starts_comment(raw[end]) && is_blank(raw[end - 1])))
	{
		++end;
	}
	while (begin < end && is_blank(raw[end - 1]))
	{
		--end;
	}
	if (begin == end)
	{
		// A value set later belongs right after "= ", not next to a comment further away.
		begin = equals + 1;
		if (raw.size() > begin && (' ' == raw[begin] || '\t' == raw[begin]))
		{
			++begin;
		}
		end = begin;
	}
	line.value_begin = begin;
	line.value_end = end;
	return line;
}

/** @brief The value inside an entry's line. */
std::string value_of(std::string_view raw)
{
	const Line line = parse_line(raw).value_or(Line{});

	return std::string(raw.substr(line.value_begin, line.value_end - line.value_begin));
}

/** @brief An entry's line with another value in it. */
std::string with_value(std::string_view raw, std::string_view value)
{
	const Line line = parse_line(raw).value_or(Line{});
	const std::string_view head = raw.substr(0, line.value_begin);
	const std::string_view tail = raw.substr(line.value_end);
	const bool was_empty = line.value_begin == line.value_end;
	const bool pad_front = was_empty && !value.empty() && !is_blank(head.back());
	// Without the blank, a comment right behind the value would become part of it.
	const bool pad_back = !value.empty() && !tail.empty() && !is_blank(tail.front());

	return std::format("{}{}{}{}{}", head, pad_front ? " " : "", value, pad_back ? " " : "", tail);
}

/** @brief Adds the newline that a file's last line may lack. */
void end_line(std::string& raw)
{
	if (!raw.ends_with('\n'))
	{
		raw += '\n';
	}
}

} // namespace

std::optional<Line> parse_line(std::string_view raw) noexcept
{
	const std::string_view text = trim(raw);

	if (std::string_view::npos != raw.find('\0'))
	{
		return std::nullopt;
	}
	if (text.empty() || starts_comment(text.front()))
	{
		return Line{};
	}
	return ('[' == text.front()) ? parse_header(text) : parse_entry(raw);
}

bool valid_name(std::string_view name) noexcept
{
	return !name.empty() && std::ranges::all_of(name, is_name_char);
}

bool valid_value(std::string_view value) noexcept
{
	char previous = ' ';

	if (trim(value).size() != value.size())
	{
		return false;
	}
	for (const char c : value)
	{
		if ('\n' == c || '\r' == c || '\0' == c || (starts_comment(c) && is_blank(previous)))
		{
			return false;
		}
		previous = c;
	}
	return true;
}

std::optional<bool> parse_bool(std::string_view value) noexcept
{
	if ("true" == value || "on" == value || "1" == value)
	{
		return true;
	}
	if ("false" == value || "off" == value || "0" == value)
	{
		return false;
	}
	return std::nullopt;
}

Err Document::parse(std::string_view text, std::size_t* error_line)
{
	std::vector<StoredLine> lines;
	std::set<std::pair<std::string, std::string>> seen; // headers have an empty key
	std::string section;

	if (nullptr != error_line)
	{
		*error_line = 0;
	}
	while (!text.empty())
	{
		const std::string_view raw =
		    text.substr(0, std::min(text.find('\n'), text.size() - 1) + 1);
		const std::optional<Line> line = parse_line(raw);
		const bool is_comment = line && line->section.empty() && line->key.empty();

		if (line && !line->section.empty())
		{
			section = line->section;
		}
		if (!line || (!is_comment &&
		              (section.empty() || !seen.emplace(section, std::string(line->key)).second)))
		{
			if (nullptr != error_line)
			{
				*error_line = lines.size() + 1;
			}
			return Err::protocol;
		}
		lines.push_back(
		    { std::string(raw), is_comment ? std::string() : section, std::string(line->key) });
		text.remove_prefix(raw.size());
	}
	lines_ = std::move(lines);
	return Err::ok;
}

Err Document::load(const std::string& path, std::size_t* error_line)
{
	std::string text;

	if (nullptr != error_line)
	{
		*error_line = 0;
	}
	const Err err = file::read(path, MAX_FILE_SIZE, text);
	return (Err::ok == err) ? parse(text, error_line) : err;
}

std::optional<std::string> Document::get(std::string_view section, std::string_view key) const
{
	for (const StoredLine& line : lines_)
	{
		if (!line.key.empty() && section == line.section && key == line.key)
		{
			return value_of(line.raw);
		}
	}
	return std::nullopt;
}

std::vector<Entry> Document::entries() const
{
	std::vector<Entry> out;

	for (std::size_t i = 0; lines_.size() > i; ++i)
	{
		if (!lines_[i].key.empty())
		{
			out.push_back({ lines_[i].section, lines_[i].key, value_of(lines_[i].raw), i + 1 });
		}
	}
	return out;
}

Err Document::set(std::string_view section, std::string_view key, std::string_view value)
{
	std::vector<StoredLine> lines = lines_;
	std::size_t section_end = 0;

	if (!valid_name(section) || !valid_name(key) || !valid_value(value))
	{
		return Err::invalid;
	}
	for (std::size_t i = 0; lines.size() > i; ++i)
	{
		if (section == lines[i].section && key == lines[i].key)
		{
			lines[i].raw = with_value(lines[i].raw, value);
			lines_ = std::move(lines);
			return Err::ok;
		}
		if (section == lines[i].section)
		{
			section_end = i + 1;
		}
	}
	if (0 == section_end)
	{
		if (!lines.empty())
		{
			end_line(lines.back().raw);
		}
		if (!lines.empty() && !trim(lines.back().raw).empty())
		{
			lines.push_back({ "\n", {}, {} });
		}
		lines.push_back({ std::format("[{}]\n", section), std::string(section), {} });
		section_end = lines.size();
	}
	end_line(lines[section_end - 1].raw);
	lines.insert(
	    lines.begin() + static_cast<std::ptrdiff_t>(section_end),
	    { std::format("{} = {}\n", key, value), std::string(section), std::string(key) });
	lines_ = std::move(lines);
	return Err::ok;
}

std::string Document::text() const
{
	std::string out;

	for (const StoredLine& line : lines_)
	{
		out += line.raw;
	}
	return out;
}

Err Document::save(const std::string& path) const
{
	struct stat old = {};
	const bool exists = 0 == ::stat(path.c_str(), &old);

	return file::write(path, text(), exists ? (old.st_mode & 07777U) : 0644U);
}

} // namespace vpn::ini
