/**
 * @file error.hpp
 * @brief Error codes shared by every useless-vpn module.
 */
#ifndef VPN_ERROR_HPP
#define VPN_ERROR_HPP

namespace vpn
{

/** Result of an operation. Functions that return it must have their result checked. */
enum class [[nodiscard]] Err
{
	ok = 0,
	invalid,   /**< Bad argument or value. */
	no_memory, /**< Out of memory, or a fixed-size pool or table is full. */
	io,        /**< A system call failed. */
	protocol,  /**< The peer or a file broke the format. */
	timeout,
	crypto, /**< Authentication or another cryptographic operation failed. */
	closed, /**< The other side or the object is gone. */
	busy,
	again,      /**< Nothing to do now, try later. */
	unsupported /**< Well formed, but the peer needs something that isn't known here. */
};

/**
 * @brief Short, static, human-readable name of an error code.
 * @param err Error code.
 * @return Never nullptr. Unknown values give "unknown error".
 */
const char* to_string(Err err) noexcept;

} // namespace vpn

#endif // VPN_ERROR_HPP
