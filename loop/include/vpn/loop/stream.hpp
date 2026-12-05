/**
 * @file stream.hpp
 * @brief Writing to and closing libuv TCP streams, shared by the client and the server.
 */
#ifndef VPN_LOOP_STREAM_HPP
#define VPN_LOOP_STREAM_HPP

#include "vpn/loop/uv.hpp"

#include <cstdint>
#include <vector>

namespace vpn::loop
{

/**
 * @brief Writes bytes. The write request owns them until libuv is done with them. A failed write
 *        shows up later as a broken connection on the read side.
 * @param stream A connected stream.
 * @param bytes Bytes to send. Empty does nothing.
 * @return true when the write started, false when libuv refused it or memory ran out.
 */
bool write_owned(uv_stream_t& stream, std::vector<std::uint8_t> bytes) noexcept;

/**
 * @brief Stops reading and closes a TCP connection once its queued writes are out, or after
 *        linger_ms when the peer doesn't read. Closing at once would cancel the writes. The
 *        connection keeps the loop alive until then.
 * @param loop The connection's loop.
 * @param tcp The connection. Nothing happens for nullptr.
 * @param linger_ms The longest wait.
 */
void close_after_writes(uv_loop_t* loop, HandlePtr<uv_tcp_t> tcp, std::uint64_t linger_ms) noexcept;

} // namespace vpn::loop

#endif // VPN_LOOP_STREAM_HPP
