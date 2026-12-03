/**
 * @file atomic_file.hpp
 * @brief Whole-file reads, and writes that never leave a half-written file behind.
 */
#ifndef VPN_ATOMIC_FILE_HPP
#define VPN_ATOMIC_FILE_HPP

#include "vpn/error.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace vpn::file
{

/**
 * @brief Reads a whole regular file.
 * @param path File path.
 * @param max_len Largest accepted size.
 * @param out Receives the contents. Unchanged on failure.
 * @return Err::ok, or Err::io when the file can't be read completely, isn't a regular file or is
 *         larger than max_len.
 */
Err read(const std::string& path, std::size_t max_len, std::string& out);

/**
 * @brief Replaces a file in one step: writes a new file next to it, syncs it, then renames it over
 *        the old one. A symlink is followed, so it stays a symlink. When run as root, the existing
 *        file's owner is kept.
 * @param path File path.
 * @param data New contents.
 * @param mode Permissions of the result, e.g. 0600.
 * @return Err::ok, or Err::io. On failure the old file is unchanged.
 */
Err write(const std::string& path, std::string_view data, mode_t mode);

} // namespace vpn::file

#endif // VPN_ATOMIC_FILE_HPP
