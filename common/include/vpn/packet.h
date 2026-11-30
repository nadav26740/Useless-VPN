/**
 * @file packet.h
 * @brief PacketHeader and PacketCodec (prefix PKT_): the encrypted packet of
 *        SRD/docs/02-protocol.md §5.
 *
 * Layout: flags u8 | key_id u8 | counter u64 (big-endian) | ciphertext | tag 16 B.
 * The 10-byte header is the AEAD associated data. nonce = 0x00000000 || counter (big-endian).
 * Sealing and opening happen in place in a PacketBuffer.
 */
#ifndef VPN_PACKET_H
#define VPN_PACKET_H

#include "vpn/buffer.h"
#include "vpn/crypto.h"
#include "vpn/keys.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PKT_HEADER_SIZE 10
#define PKT_TAG_SIZE 16
#define PKT_OVERHEAD (PKT_HEADER_SIZE + PKT_TAG_SIZE)
#define PKT_FLAG_TUNNEL 0x01u   /**< bit0 = 1: tunnel data; 0: control message. */
#define PKT_FLAGS_RESERVED 0xFEu

typedef struct
{
	uint8_t flags;
	uint8_t key_id;
	uint64_t counter;
} packet_header_t;

typedef struct packet_codec packet_codec_t;

/**
 * @brief Writes a header in wire format.
 * @param hdr Header.
 * @param out PKT_HEADER_SIZE bytes.
 */
void PKT_EncodeHeader(const packet_header_t* hdr, uint8_t* out);

/**
 * @brief Parses a header.
 * @param in Bytes.
 * @param len Number of bytes available.
 * @param out Receives the header.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO when len < PKT_HEADER_SIZE or a
 *         reserved flag bit is set.
 */
int PKT_DecodeHeader(const uint8_t* in, size_t len, packet_header_t* out);

/** @brief True when the header marks tunnel data. @param hdr Header. @return bit0 set. */
bool PKT_IsTunnel(const packet_header_t* hdr);

/**
 * @brief Builds the 12-byte AEAD nonce: four zero bytes then the counter big-endian.
 * @param counter Packet counter.
 * @param nonce CRYPTO_NONCE_SIZE bytes.
 */
void PKT_MakeNonce(uint64_t counter, uint8_t* nonce);

/**
 * @brief Creates a codec bound to a crypto implementation and a key set.
 * @param crypto Crypto implementation.
 * @param keys Key set; not owned, must outlive the codec.
 * @return The codec, or NULL on NULL arguments or out of memory.
 */
packet_codec_t* PKT_Create(i_crypto_t crypto, session_keys_t* keys);

/** @brief Destroys a codec (not its key set). @param codec Codec; NULL is ignored. */
void PKT_Destroy(packet_codec_t* codec);

/**
 * @brief Encrypts the buffer's data in place: prepends the header into the headroom and appends
 *        the tag into the tailroom. Takes the next send counter.
 * @param codec Codec.
 * @param buf Buffer holding the plaintext; needs PKT_HEADER_SIZE headroom and PKT_TAG_SIZE tailroom.
 * @param flags 0 (control) or PKT_FLAG_TUNNEL.
 * @return VPN_OK; VPN_EINVAL for bad arguments, reserved flags, no room or no keys; VPN_ECLOSED at
 *         the counter hard limit; VPN_ECRYPTO if encryption fails. On failure buf is unchanged.
 */
int PKT_Seal(packet_codec_t* codec, packet_buffer_t* buf, uint8_t flags);

/**
 * @brief Decrypts an encrypted packet in place, in the receive order of §5: key lookup by key_id,
 *        replay check, AEAD open, replay-window update, then KEYS_OnValidRecv. On success the
 *        buffer holds only the plaintext.
 * @param codec Codec.
 * @param buf Buffer holding header || ciphertext || tag.
 * @param now_ms Monotonic time in milliseconds (grace window).
 * @param hdr Receives the header (may be NULL).
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a short packet or reserved flag
 *         bits; VPN_ECRYPTO for an unknown key_id, a replayed or too-old counter, or a failed
 *         authentication. The data is unusable after a VPN_ECRYPTO.
 */
int PKT_Open(packet_codec_t* codec, packet_buffer_t* buf, uint64_t now_ms, packet_header_t* hdr);

#endif /* VPN_PACKET_H */
