/**
 * @file file_error.hpp
 * @brief Describes what is wrong with a config or user file.
 */
#ifndef VPN_FILE_ERROR_HPP
#define VPN_FILE_ERROR_HPP

#include <cstddef>
#include <string>

namespace vpn
{

/** Why a file is invalid. */
struct FileError
{
	std::size_t line = 0; /**< Counted from 1. 0 when the problem isn't in one line. */
	std::string reason;
};

} // namespace vpn

#endif // VPN_FILE_ERROR_HPP
