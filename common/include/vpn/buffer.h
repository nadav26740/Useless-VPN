/**
 * @file buffer.h
 * @brief PacketBuffer and BufferPool (prefix BUF_).
 *
 * A packet buffer is one contiguous block: [headroom | data (len) | tailroom]. Headers and
 * framing are prepended into the headroom and the AEAD tag is appended into the tailroom, so
 * no packet is ever copied. The pool preallocates every buffer at creation time and has no lock:
 * it belongs to one thread (decision C10).
 */
#ifndef VPN_BUFFER_H
#define VPN_BUFFER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Default headroom: room for the UDP session_id (4) + packet header (10), rounded up. */
#define BUF_DEFAULT_HEADROOM 16

/** A packet buffer. Fields are public for speed; use the helpers to move the data window. */
typedef struct packet_buffer
{
	uint8_t* base;              /**< Start of the storage block. */
	size_t cap;                 /**< Size of the storage block. */
	size_t off;                 /**< Offset of the first data byte. */
	size_t len;                 /**< Number of data bytes. */
	struct packet_buffer* next; /**< Free-list link (owned by the pool) or a user batch link. */
	bool in_pool;               /**< True while the buffer sits in its pool's free list. */
} packet_buffer_t;

typedef struct buffer_pool buffer_pool_t;

/**
 * @brief Initialises a buffer over caller-owned memory (for stack buffers and tests).
 * @param buf Buffer to initialise.
 * @param mem Storage, at least cap bytes.
 * @param cap Storage size.
 * @param headroom Initial data offset; must be <= cap.
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or headroom > cap.
 */
int BUF_Init(packet_buffer_t* buf, uint8_t* mem, size_t cap, size_t headroom);

/** @brief Returns a pointer to the first data byte. @param buf Buffer. @return Data pointer. */
uint8_t* BUF_Data(const packet_buffer_t* buf);

/** @brief Returns the free bytes in front of the data. @param buf Buffer. @return Headroom. */
size_t BUF_Headroom(const packet_buffer_t* buf);

/** @brief Returns the free bytes after the data. @param buf Buffer. @return Tailroom. */
size_t BUF_Tailroom(const packet_buffer_t* buf);

/**
 * @brief Grows the data window to the front by n bytes (prepend).
 * @param buf Buffer.
 * @param n Bytes to prepend.
 * @return Pointer to the new first byte, or NULL when the headroom is smaller than n.
 */
uint8_t* BUF_Push(packet_buffer_t* buf, size_t n);

/**
 * @brief Removes n bytes from the front of the data window.
 * @param buf Buffer.
 * @param n Bytes to remove.
 * @return Pointer to the new first byte, or NULL when len < n.
 */
uint8_t* BUF_Pull(packet_buffer_t* buf, size_t n);

/**
 * @brief Grows the data window at the end by n bytes (append).
 * @param buf Buffer.
 * @param n Bytes to append.
 * @return Pointer to the first appended byte, or NULL when the tailroom is smaller than n.
 */
uint8_t* BUF_Put(packet_buffer_t* buf, size_t n);

/**
 * @brief Shrinks the data window to len bytes (drops bytes at the end).
 * @param buf Buffer.
 * @param len New length.
 * @return VPN_OK, or VPN_EINVAL when len is larger than the current length.
 */
int BUF_Trim(packet_buffer_t* buf, size_t len);

/**
 * @brief Empties the buffer and sets the data offset back to headroom.
 * @param buf Buffer.
 * @param headroom New offset; clamped to cap.
 */
void BUF_Reset(packet_buffer_t* buf, size_t headroom);

/**
 * @brief Creates a pool of count buffers of buf_size bytes each, all allocated up front.
 * @param count Number of buffers (>= 1).
 * @param buf_size Storage size of each buffer (> headroom).
 * @param headroom Data offset of a freshly acquired buffer.
 * @return The pool, or NULL on invalid arguments or out of memory.
 */
buffer_pool_t* BUF_CreatePool(size_t count, size_t buf_size, size_t headroom);

/**
 * @brief Destroys a pool and its storage. Every buffer must have been released.
 * @param pool Pool; NULL is ignored.
 */
void BUF_DestroyPool(buffer_pool_t* pool);

/**
 * @brief Takes a buffer from the pool, empty, with the pool's headroom.
 * @param pool Pool.
 * @return A buffer, or NULL when the pool is exhausted (or pool is NULL).
 */
packet_buffer_t* BUF_Acquire(buffer_pool_t* pool);

/**
 * @brief Returns a buffer to its pool. A buffer must be released exactly once; a second release
 *        of the same buffer, or a buffer from another pool, is ignored.
 * @param pool Pool the buffer came from.
 * @param buf Buffer; NULL is ignored.
 */
void BUF_Release(buffer_pool_t* pool, packet_buffer_t* buf);

/** @brief Number of free buffers. @param pool Pool. @return Free count (0 for NULL). */
size_t BUF_Available(const buffer_pool_t* pool);

/** @brief Storage size of each buffer. @param pool Pool. @return Size (0 for NULL). */
size_t BUF_BufferSize(const buffer_pool_t* pool);

#endif /* VPN_BUFFER_H */
