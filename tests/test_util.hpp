/**
 * @file test_util.hpp
 * @brief Helpers shared by tests: temporary directories, whole files and hex strings.
 */
#ifndef VPN_TEST_UTIL_HPP
#define VPN_TEST_UTIL_HPP

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::test
{

/** @brief A fresh temporary directory, removed with everything in it on destruction. */
class TempDir
{
public:
	/** @param parent Where to make it, e.g. a folder on another filesystem. */
	explicit TempDir(const std::filesystem::path& parent = std::filesystem::temp_directory_path())
	{
		std::string name = (parent / "vpntest-XXXXXX").string();

		if (nullptr == ::mkdtemp(name.data()))
		{
			throw std::runtime_error("mkdtemp failed");
		}
		path_ = name;
	}

	~TempDir()
	{
		std::error_code ignored;
		std::filesystem::remove_all(path_, ignored);
	}

	TempDir(const TempDir&) = delete;
	TempDir& operator=(const TempDir&) = delete;

	/** @brief Path of a file inside the directory. */
	std::string file(std::string_view name) const
	{
		return (path_ / name).string();
	}

private:
	std::filesystem::path path_;
};

/** @brief Reads a whole file. Throws when it can't be opened. */
inline std::string read_text(const std::string& path)
{
	std::ifstream in(path, std::ios::binary);

	if (!in)
	{
		throw std::runtime_error("can't read " + path);
	}
	return { std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>() };
}

/** @brief Writes a file with the given permissions, e.g. 0600. Throws on failure. */
inline void write_text(const std::string& path, std::string_view text, unsigned mode = 0644)
{
	std::ofstream out(path, std::ios::binary | std::ios::trunc);

	out << text;
	out.close();
	if (!out)
	{
		throw std::runtime_error("can't write " + path);
	}
	std::filesystem::permissions(path, static_cast<std::filesystem::perms>(mode));
}

/** @brief Decodes a hex string. Throws on an odd length or a bad digit. */
inline std::vector<std::uint8_t> from_hex(std::string_view hex)
{
	std::vector<std::uint8_t> out;

	if (0 != hex.size() % 2)
	{
		throw std::runtime_error("odd hex length");
	}
	for (std::size_t i = 0; hex.size() > i; i += 2)
	{
		const std::string digits(hex.substr(i, 2));
		std::size_t used = 0;
		const unsigned long value = std::stoul(digits, &used, 16);

		if (2 != used)
		{
			throw std::runtime_error("bad hex digit");
		}
		out.push_back(static_cast<std::uint8_t>(value));
	}
	return out;
}

} // namespace vpn::test

#endif // VPN_TEST_UTIL_HPP
