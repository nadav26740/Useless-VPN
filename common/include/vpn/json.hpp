/**
 * @file json.hpp
 * @brief A small writer for flat JSON objects on one line: vpnctl's `--format=json`
 *        (SRD/docs/04-config-and-control.md §5). It only writes; nothing here parses JSON.
 */
#ifndef VPN_JSON_HPP
#define VPN_JSON_HPP

#include <cstdint>
#include <string>
#include <string_view>

namespace vpn::json
{

/**
 * @brief Appends text as a JSON string: in double quotes, with `"` and `\` escaped by a
 *        backslash, and every control character (below 0x20) as `\u00XX`. Other bytes, UTF-8
 *        included, are copied as they are.
 * @param out Receives the string.
 * @param text The text.
 * @throws std::bad_alloc when out can't grow.
 */
void append_string(std::string& out, std::string_view text);

/**
 * One JSON object, written on one line without spaces. Members keep the order they were added in.
 * Nothing checks that keys are unique. Every member function throws std::bad_alloc when memory
 * runs out.
 */
class Object
{
public:
	/**
	 * @brief Adds a string member.
	 * @param key The member's name.
	 * @param value Its value, escaped by append_string().
	 * @return This object.
	 */
	Object& string(std::string_view key, std::string_view value);

	/**
	 * @brief Adds a number member.
	 * @param key The member's name.
	 * @param value Its value.
	 * @return This object.
	 */
	Object& number(std::string_view key, std::uint64_t value);

	/**
	 * @brief Adds a true or false member.
	 * @param key The member's name.
	 * @param value Its value.
	 * @return This object.
	 */
	Object& boolean(std::string_view key, bool value);

	/**
	 * @brief Adds a null member.
	 * @param key The member's name.
	 * @return This object.
	 */
	Object& null(std::string_view key);

	/**
	 * @brief Adds an object member.
	 * @param key The member's name.
	 * @param value The object, copied as it is now.
	 * @return This object.
	 */
	Object& object(std::string_view key, const Object& value);

	/** @return The object, e.g. `{"ok":true}`. `{}` without members. */
	[[nodiscard]] std::string text() const;

private:
	/** @brief Starts a member: a comma when it isn't the first, the key and a colon. */
	void key(std::string_view key);

	std::string members_;
};

} // namespace vpn::json

#endif // VPN_JSON_HPP
