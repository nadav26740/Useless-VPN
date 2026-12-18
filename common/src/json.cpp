#include "vpn/json.hpp"

#include <string>

namespace vpn::json
{

namespace
{

constexpr unsigned char FIRST_PRINTABLE = 0x20;
constexpr std::string_view HEX = "0123456789abcdef";
constexpr unsigned NIBBLE_BITS = 4;
constexpr unsigned NIBBLE_MASK = 0xF;

} // namespace

void append_string(std::string& out, std::string_view text)
{
	out += '"';
	for (const char c : text)
	{
		const auto byte = static_cast<unsigned char>(c);

		if ('"' == c || '\\' == c)
		{
			out += '\\';
			out += c;
		}
		else if (FIRST_PRINTABLE > byte)
		{
			out += "\\u00";
			out += HEX[byte >> NIBBLE_BITS];
			out += HEX[byte & NIBBLE_MASK];
		}
		else
		{
			out += c;
		}
	}
	out += '"';
}

Object& Object::string(std::string_view key, std::string_view value)
{
	this->key(key);
	append_string(members_, value);
	return *this;
}

Object& Object::number(std::string_view key, std::uint64_t value)
{
	this->key(key);
	members_ += std::to_string(value);
	return *this;
}

Object& Object::boolean(std::string_view key, bool value)
{
	this->key(key);
	members_ += value ? "true" : "false";
	return *this;
}

Object& Object::null(std::string_view key)
{
	this->key(key);
	members_ += "null";
	return *this;
}

Object& Object::object(std::string_view key, const Object& value)
{
	this->key(key);
	members_ += value.text();
	return *this;
}

std::string Object::text() const
{
	return "{" + members_ + "}";
}

void Object::key(std::string_view key)
{
	if (!members_.empty())
	{
		members_ += ',';
	}
	append_string(members_, key);
	members_ += ':';
}

} // namespace vpn::json
