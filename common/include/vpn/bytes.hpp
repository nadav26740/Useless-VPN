/**
 * @file bytes.hpp
 * @brief Big-endian reads and writes for the codecs. The caller checks the bounds.
 */
#ifndef VPN_BYTES_HPP
#define VPN_BYTES_HPP

#include <concepts>
#include <cstddef>
#include <cstdint>

namespace vpn::bytes
{

/**
 * @brief Writes an unsigned integer big-endian.
 * @param out Receives sizeof(T) bytes.
 * @param value Integer.
 */
template <std::unsigned_integral T>
constexpr void put(std::uint8_t* out, T value) noexcept
{
	for (std::size_t i = sizeof(T); 0 < i; --i)
	{
		out[i - 1] = static_cast<std::uint8_t>(value & 0xFFU);
		value = static_cast<T>(static_cast<std::uint64_t>(value) >> 8);
	}
}

/**
 * @brief Reads an unsigned integer big-endian.
 * @param in sizeof(T) bytes.
 * @return The integer.
 */
template <std::unsigned_integral T>
[[nodiscard]] constexpr T get(const std::uint8_t* in) noexcept
{
	std::uint64_t value = 0;

	for (std::size_t i = 0; sizeof(T) > i; ++i)
	{
		value = (value << 8) | in[i];
	}
	return static_cast<T>(value);
}

} // namespace vpn::bytes

#endif // VPN_BYTES_HPP
