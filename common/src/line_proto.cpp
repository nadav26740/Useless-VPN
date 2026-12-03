#include "vpn/line_proto.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>

namespace vpn::line
{

namespace
{

constexpr std::size_t MAX_COUNT = 100000;
constexpr std::string_view COUNT_PREFIX = "OK count=";

constexpr std::string_view prefix(Kind kind) noexcept
{
	switch (kind)
	{
	case Kind::ok:
		return "OK";
	case Kind::err:
		return "ERR";
	case Kind::row:
		return "ROW";
	case Kind::event:
		return "EVENT";
	}
	return "";
}

bool is_utf8_continuation(char c) noexcept
{
	return 0x80U == (static_cast<unsigned char>(c) & 0xC0U);
}

} // namespace

std::span<char> Reader::space() noexcept
{
	std::memmove(buffer_.data(), buffer_.data() + start_, end_ - start_);
	end_ -= start_;
	start_ = 0;
	return std::span<char>(buffer_).subspan(end_);
}

void Reader::commit(std::size_t size) noexcept
{
	end_ += std::min(size, buffer_.size() - end_);
}

Err Reader::next(std::string_view& text) noexcept
{
	const std::string_view received(buffer_.data() + start_, end_ - start_);
	const std::size_t length = received.substr(0, MAX_LEN).find('\n');

	if (std::string_view::npos == length)
	{
		return (MAX_LEN <= received.size()) ? Err::protocol : Err::again;
	}
	text = received.substr(0, length);
	if (text.ends_with('\r'))
	{
		text.remove_suffix(1);
	}
	start_ += length + 1;
	return Err::ok;
}

std::vector<std::string_view> split(std::string_view text)
{
	std::vector<std::string_view> fields;

	while (!text.empty())
	{
		const std::size_t length = std::min(text.find(' '), text.size());

		if (0 < length)
		{
			fields.push_back(text.substr(0, length));
		}
		text.remove_prefix(std::min(length + 1, text.size()));
	}
	return fields;
}

std::optional<std::string> format(Kind kind, std::string_view text)
{
	std::string out(prefix(kind));

	if (!text.empty())
	{
		out += ' ';
		out += text;
		std::ranges::replace_if(out, [](char c) { return '\n' == c || '\r' == c; }, ' ');
	}
	if (MAX_LEN <= out.size())
	{
		if (Kind::ok == kind || Kind::row == kind)
		{
			return std::nullopt;
		}
		std::size_t end = MAX_LEN - 1;

		while (is_utf8_continuation(out[end]))
		{
			--end;
		}
		out.resize(end);
	}
	out += '\n';
	return out;
}

std::optional<Kind> kind_of(std::string_view text) noexcept
{
	const std::string_view first = text.substr(0, text.find(' '));

	for (const Kind kind : { Kind::ok, Kind::err, Kind::row, Kind::event })
	{
		if (prefix(kind) == first)
		{
			return kind;
		}
	}
	return std::nullopt;
}

std::string_view rest_of(std::string_view text) noexcept
{
	const std::size_t space = text.find(' ');

	return (std::string_view::npos == space) ? std::string_view{} : text.substr(space + 1);
}

std::optional<std::size_t> parse_count(std::string_view text) noexcept
{
	std::size_t count = 0;

	if (!text.starts_with(COUNT_PREFIX))
	{
		return std::nullopt;
	}
	text.remove_prefix(COUNT_PREFIX.size());
	const char* const begin = text.data();
	const char* const end = begin + text.size();
	const std::from_chars_result result = std::from_chars(begin, end, count);

	if (std::errc{} != result.ec || end != result.ptr || MAX_COUNT < count)
	{
		return std::nullopt;
	}
	return count;
}

} // namespace vpn::line
