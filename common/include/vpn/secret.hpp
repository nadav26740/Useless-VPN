/**
 * @file secret.hpp
 * @brief Memory for secrets: it wipes itself, and it can't be copied by accident.
 */
#ifndef VPN_SECRET_HPP
#define VPN_SECRET_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <openssl/crypto.h>
#include <span>
#include <string>

namespace vpn
{

/** @brief Wipes memory in a way the compiler can't optimise away. */
inline void wipe(std::span<std::uint8_t> memory) noexcept
{
	OPENSSL_cleanse(memory.data(), memory.size());
}

/** @brief Wipes a string that held a secret, with its unused capacity, then empties it. */
inline void wipe(std::string& text) noexcept
{
	text.resize(text.capacity()); // never allocates
	OPENSSL_cleanse(text.data(), text.size());
	text.clear();
}

/** N secret bytes, zero at first. Move-only: moving wipes the source, destruction wipes the rest. */
template <std::size_t N>
class SecretBytes
{
public:
	SecretBytes() noexcept = default;

	~SecretBytes()
	{
		clear();
	}

	SecretBytes(const SecretBytes&) = delete;
	SecretBytes& operator=(const SecretBytes&) = delete;

	SecretBytes(SecretBytes&& other) noexcept : bytes_(other.bytes_)
	{
		other.clear();
	}

	SecretBytes& operator=(SecretBytes&& other) noexcept
	{
		if (this != &other)
		{
			bytes_ = other.bytes_;
			other.clear();
		}
		return *this;
	}

	/** @brief Sets every byte to zero. */
	void clear() noexcept
	{
		wipe(std::span<std::uint8_t>(bytes_));
	}

	/** @return The bytes. */
	[[nodiscard]] std::span<std::uint8_t, N> span() noexcept
	{
		return bytes_;
	}

	/** @return The bytes. */
	[[nodiscard]] std::span<const std::uint8_t, N> span() const noexcept
	{
		return bytes_;
	}

	/** @return Pointer to the first byte. */
	[[nodiscard]] std::uint8_t* data() noexcept
	{
		return bytes_.data();
	}

	/** @return Pointer to the first byte. */
	[[nodiscard]] const std::uint8_t* data() const noexcept
	{
		return bytes_.data();
	}

	/** @return N. */
	[[nodiscard]] static constexpr std::size_t size() noexcept
	{
		return N;
	}

private:
	std::array<std::uint8_t, N> bytes_{};
};

} // namespace vpn

#endif // VPN_SECRET_HPP
