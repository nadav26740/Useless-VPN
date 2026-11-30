/**
 * @file bytes.h
 * @brief Private big-endian read/write helpers for the codecs in vpn_common.
 */
#ifndef VPN_BYTES_H
#define VPN_BYTES_H

#include <stdint.h>

/** @brief Writes a u16 big-endian. */
static inline void BYTES_PutU16(uint8_t* p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

/** @brief Writes a u32 big-endian. */
static inline void BYTES_PutU32(uint8_t* p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

/** @brief Writes a u64 big-endian. */
static inline void BYTES_PutU64(uint8_t* p, uint64_t v)
{
	int i = 0;

	for (i = 0; 8 > i; ++i)
	{
		p[i] = (uint8_t)(v >> (56 - 8 * i));
	}
}

/** @brief Reads a u16 big-endian. */
static inline uint16_t BYTES_GetU16(const uint8_t* p)
{
	return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

/** @brief Reads a u32 big-endian. */
static inline uint32_t BYTES_GetU32(const uint8_t* p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/** @brief Reads a u64 big-endian. */
static inline uint64_t BYTES_GetU64(const uint8_t* p)
{
	uint64_t v = 0;
	int i = 0;

	for (i = 0; 8 > i; ++i)
	{
		v = (v << 8) | p[i];
	}
	return v;
}

#endif /* VPN_BYTES_H */
