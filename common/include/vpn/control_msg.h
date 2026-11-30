/**
 * @file control_msg.h
 * @brief ControlMessage and ControlType (prefix CTRL_): the 13 control messages of
 *        SRD/docs/02-protocol.md §6 and the error/close codes of §9.
 *
 * Wire format (the plaintext of an encrypted packet with flags = 0):
 * type u8 | request_id u32 | payload_len u16 | payload. payload_len must match the remaining
 * bytes exactly, and each type has a fixed payload size (TUN_CONFIG and ERROR are variable).
 */
#ifndef VPN_CONTROL_MSG_H
#define VPN_CONTROL_MSG_H

#include "vpn/tun_config.h"

#include <stddef.h>
#include <stdint.h>

typedef enum
{
	CTRL_HEARTBEAT = 0x01,
	CTRL_PONG = 0x02,
	CTRL_CLIENT_AUTH = 0x03,
	CTRL_TUN_CONFIG = 0x04,
	CTRL_REKEY = 0x05,
	CTRL_REKEY_ACK = 0x06,
	CTRL_UDP_REGISTER = 0x07,
	CTRL_UDP_REGISTER_ACK = 0x08,
	CTRL_UDP_PROBE = 0x09,
	CTRL_UDP_PROBE_PONG = 0x0A,
	CTRL_FALLBACK_NOTICE = 0x0B,
	CTRL_ERROR = 0x0C,
	CTRL_CLOSE = 0x0D
} ctrl_type_t;

/** Error and close codes (u16), §9. */
typedef enum
{
	CTRL_CODE_NORMAL = 0x0000,
	CTRL_CODE_VERSION_UNSUPPORTED = 0x0001,
	CTRL_CODE_CLOCK_SKEW = 0x0002,
	CTRL_CODE_AUTH_FAILED = 0x0003,
	CTRL_CODE_NO_ADDRESS = 0x0004,
	CTRL_CODE_PROTOCOL_ERROR = 0x0005,
	CTRL_CODE_UDP_UNAVAILABLE = 0x0006,
	CTRL_CODE_REKEY_FAILED = 0x0007,
	CTRL_CODE_SHUTDOWN = 0x0008,
	CTRL_CODE_TIMEOUT = 0x0009,
	CTRL_CODE_SERVER_BUSY = 0x000A,
	CTRL_CODE_INTERNAL = 0x000B,
	CTRL_CODE_REVOKED = 0x000C
} ctrl_code_t;

#define CTRL_HEADER_SIZE 7
#define CTRL_MAX_ERROR_TEXT 255
#define CTRL_MAX_SIZE (CTRL_HEADER_SIZE + 3 + CTRL_MAX_ERROR_TEXT)

typedef struct
{
	ctrl_type_t type;
	uint32_t request_id; /**< Requests: incrementing, never 0. Replies echo it. Unsolicited: 0. */
	union
	{
		struct
		{
			uint8_t client_pub[32];
			uint8_t sig[64];
		} client_auth;               /**< CLIENT_AUTH */
		tun_config_t tun_config;     /**< TUN_CONFIG */
		struct
		{
			uint8_t new_key_id;
			uint8_t eph_pub[32];
		} rekey;                     /**< REKEY and REKEY_ACK */
		uint64_t probe_nonce;        /**< UDP_PROBE and UDP_PROBE_PONG */
		uint16_t reason;             /**< FALLBACK_NOTICE and CLOSE (a ctrl_code_t for CLOSE) */
		struct
		{
			uint16_t code;           /**< ctrl_code_t */
			uint8_t text_len;
			char text[CTRL_MAX_ERROR_TEXT + 1]; /**< NUL-terminated after decode. */
		} error;                     /**< ERROR */
	} u;
} ctrl_msg_t;

/**
 * @brief Returns the encoded size (header + payload) of a message.
 * @param msg Message.
 * @return Size in bytes, or 0 for an unknown type.
 */
size_t CTRL_EncodedSize(const ctrl_msg_t* msg);

/**
 * @brief Encodes a message.
 * @param msg Message.
 * @param out Output buffer.
 * @param cap Size of out.
 * @param written Receives the number of bytes written.
 * @return VPN_OK; VPN_EINVAL for NULL arguments, an unknown type, cap too small or an invalid
 *         TUN_CONFIG payload.
 */
int CTRL_Encode(const ctrl_msg_t* msg, uint8_t* out, size_t cap, size_t* written);

/**
 * @brief Decodes a message.
 * @param in Bytes (the decrypted plaintext).
 * @param len Number of bytes.
 * @param out Receives the message.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a short header, an unknown type,
 *         payload_len not matching the remaining bytes, or a payload of the wrong size or content.
 */
int CTRL_Decode(const uint8_t* in, size_t len, ctrl_msg_t* out);

/**
 * @brief Fills an ERROR message; text longer than 255 bytes is truncated.
 * @param msg Message to fill.
 * @param request_id 0 for a fatal error, otherwise the refused request's id.
 * @param code Error code.
 * @param text Free text (may be NULL).
 */
void CTRL_MakeError(ctrl_msg_t* msg, uint32_t request_id, ctrl_code_t code, const char* text);

/**
 * @brief Returns the name of a control type, e.g. "HEARTBEAT".
 * @param type Type.
 * @return Static string; "UNKNOWN" for other values.
 */
const char* CTRL_TypeName(int type);

/**
 * @brief Returns the name of an error/close code, e.g. "AUTH_FAILED".
 * @param code Code.
 * @return Static string; "UNKNOWN" for other values.
 */
const char* CTRL_CodeName(int code);

#endif /* VPN_CONTROL_MSG_H */
