/**
 * @file fuzz_util.hpp
 * @brief Helpers for fuzz targets: a check that aborts, and a reader for structured input.
 */
#ifndef VPN_TESTS_FUZZ_UTIL_HPP
#define VPN_TESTS_FUZZ_UTIL_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string_view>

/** Aborts when a property doesn't hold, so libFuzzer saves the input. */
#define FUZZ_CHECK(cond)                                                                   \
	do                                                                                     \
	{                                                                                      \
		if (!(cond))                                                                       \
		{                                                                                  \
			std::fprintf(stderr, "%s:%d: FUZZ_CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
			std::abort();                                                                  \
		}                                                                                  \
	} while (false)

namespace vpn::fuzz
{

/** Takes pieces off the front of the fuzzer's input. Past the end, everything is 0 or empty. */
class Input
{
public:
	Input(const std::uint8_t* data, std::size_t size) noexcept
	    : rest_((nullptr == data) ? std::span<const std::uint8_t>{}
	                              : std::span<const std::uint8_t>(data, size))
	{
	}

	/** @return The next byte, or 0. */
	std::uint8_t byte() noexcept
	{
		if (rest_.empty())
		{
			return 0;
		}
		const std::uint8_t value = rest_.front();

		rest_ = rest_.subspan(1);
		return value;
	}

	/** @return The next 8 bytes as a number. */
	std::uint64_t u64() noexcept
	{
		std::uint64_t value = 0;

		for (int i = 0; 8 > i; ++i)
		{
			value = (value << 8U) | byte();
		}
		return value;
	}

	/** @return Up to `count` bytes. */
	std::span<const std::uint8_t> take(std::size_t count) noexcept
	{
		const std::span<const std::uint8_t> taken = rest_.first(std::min(count, rest_.size()));

		rest_ = rest_.subspan(taken.size());
		return taken;
	}

	/** @return Everything left. */
	[[nodiscard]] std::span<const std::uint8_t> rest() const noexcept
	{
		return rest_;
	}

	/** @return Everything left as text. */
	[[nodiscard]] std::string_view text() const noexcept
	{
		return { reinterpret_cast<const char*>(rest_.data()), rest_.size() };
	}

	[[nodiscard]] bool empty() const noexcept
	{
		return rest_.empty();
	}

private:
	std::span<const std::uint8_t> rest_;
};

} // namespace vpn::fuzz

#endif // VPN_TESTS_FUZZ_UTIL_HPP
