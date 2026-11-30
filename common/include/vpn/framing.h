/**
 * @file framing.h
 * @brief TcpFramer and UdpFramer (prefix FRAME_): SRD/docs/02-protocol.md §2 and §3.
 *
 * TCP: every frame is len u16 (big-endian) followed by len body bytes, 1 <= len <= 4096.
 * UDP: every datagram is session_id u32 (big-endian) followed by an encrypted packet.
 *
 * The TCP framer hands each complete body to a callback. When a frame lies entirely inside the
 * bytes passed to FRAME_TcpFeed, the callback gets a pointer into those bytes (no copy, and the
 * callback may decrypt in place). Frames split across reads are assembled in an internal buffer.
 */
#ifndef VPN_FRAMING_H
#define VPN_FRAMING_H

#include "vpn/buffer.h"

#include <stddef.h>
#include <stdint.h>

#define FRAME_TCP_PREFIX 2
#define FRAME_UDP_PREFIX 4

/**
 * Called once per complete TCP frame body. The body may be modified in place and is valid only
 * during the call. Returning non-zero stops FRAME_TcpFeed, which then returns that value.
 */
typedef int (*frame_body_cb_t)(void* ctx, uint8_t* body, size_t len);

typedef struct tcp_framer tcp_framer_t;

/**
 * @brief Creates a TCP framer.
 * @return The framer, or NULL when out of memory.
 */
tcp_framer_t* FRAME_TcpCreate(void);

/** @brief Destroys a framer. @param framer Framer; NULL is ignored. */
void FRAME_TcpDestroy(tcp_framer_t* framer);

/** @brief Drops any partial frame (used when a new connection starts). @param framer Framer. */
void FRAME_TcpReset(tcp_framer_t* framer);

/**
 * @brief Feeds received bytes; calls cb for every complete frame, in order.
 * @param framer Framer.
 * @param data Received bytes (may be modified by cb).
 * @param len Number of bytes.
 * @param cb Frame callback.
 * @param ctx Callback context.
 * @return VPN_OK when every byte was consumed; VPN_EINVAL for NULL arguments; VPN_EPROTO for a
 *         length of 0 or above MAX_FRAME_BODY (close the connection; the framer stays failed until
 *         FRAME_TcpReset); or the non-zero value returned by cb (the remaining bytes are dropped).
 */
int FRAME_TcpFeed(tcp_framer_t* framer, uint8_t* data, size_t len, frame_body_cb_t cb, void* ctx);

/**
 * @brief Prepends the u16 length into the buffer's headroom.
 * @param buf Buffer holding a body of 1..MAX_FRAME_BODY bytes, with 2 bytes of headroom.
 * @return VPN_OK; VPN_EINVAL for NULL, an empty or too long body, or no headroom.
 */
int FRAME_TcpEncapsulate(packet_buffer_t* buf);

/**
 * @brief Prepends the u32 session_id into the buffer's headroom.
 * @param buf Buffer holding an encrypted packet, with 4 bytes of headroom.
 * @param session_id Session id from TUN_CONFIG.
 * @return VPN_OK; VPN_EINVAL for NULL or no headroom.
 */
int FRAME_UdpEncapsulate(packet_buffer_t* buf, uint32_t session_id);

/**
 * @brief Removes the u32 session_id from the front of a datagram.
 * @param buf Buffer holding a datagram.
 * @param session_id Receives the session id.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO when the datagram is shorter than 4.
 */
int FRAME_UdpDecapsulate(packet_buffer_t* buf, uint32_t* session_id);

#endif /* VPN_FRAMING_H */
