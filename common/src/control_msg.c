#include "vpn/control_msg.h"

#include "bytes.h"
#include "vpn/error.h"

#include <string.h>

/** @brief Payload size of a type; SIZE_MAX for an unknown type. Variable types use the message. */
static size_t CTRL_PayloadSize(const ctrl_msg_t* msg);
/** @brief Checks that a type value is one of the 13 types. */
static int CTRL_IsKnownType(int type);

static const char* const CTRL_TYPE_NAMES[] = {
	"UNKNOWN",          "HEARTBEAT",        "PONG",       "CLIENT_AUTH", "TUN_CONFIG",
	"REKEY",            "REKEY_ACK",        "UDP_REGISTER", "UDP_REGISTER_ACK", "UDP_PROBE",
	"UDP_PROBE_PONG",   "FALLBACK_NOTICE",  "ERROR",      "CLOSE",
};

static const char* const CTRL_CODE_NAMES[] = {
	"NORMAL",        "VERSION_UNSUPPORTED", "CLOCK_SKEW", "AUTH_FAILED", "NO_ADDRESS",
	"PROTOCOL_ERROR", "UDP_UNAVAILABLE",    "REKEY_FAILED", "SHUTDOWN",  "TIMEOUT",
	"SERVER_BUSY",   "INTERNAL",            "REVOKED",
};

static int CTRL_IsKnownType(int type)
{
	return CTRL_HEARTBEAT <= type && CTRL_CLOSE >= type;
}

static size_t CTRL_PayloadSize(const ctrl_msg_t* msg)
{
	switch (msg->type)
	{
	case CTRL_HEARTBEAT:
	case CTRL_PONG:
	case CTRL_UDP_REGISTER:
	case CTRL_UDP_REGISTER_ACK:
		return 0;
	case CTRL_CLIENT_AUTH:
		return 96;
	case CTRL_TUN_CONFIG:
		return TUNCFG_EncodedSize(&msg->u.tun_config);
	case CTRL_REKEY:
	case CTRL_REKEY_ACK:
		return 33;
	case CTRL_UDP_PROBE:
	case CTRL_UDP_PROBE_PONG:
		return 8;
	case CTRL_FALLBACK_NOTICE:
	case CTRL_CLOSE:
		return 2;
	case CTRL_ERROR:
		return 3 + (size_t)msg->u.error.text_len;
	default:
		return SIZE_MAX;
	}
}

size_t CTRL_EncodedSize(const ctrl_msg_t* msg)
{
	size_t payload = 0;

	if (NULL == msg)
	{
		return 0;
	}
	payload = CTRL_PayloadSize(msg);
	return (SIZE_MAX == payload) ? 0 : CTRL_HEADER_SIZE + payload;
}

int CTRL_Encode(const ctrl_msg_t* msg, uint8_t* out, size_t cap, size_t* written)
{
	uint8_t* p = NULL;
	size_t payload = 0;
	size_t n = 0;

	if (NULL == msg || NULL == out || NULL == written || !CTRL_IsKnownType((int)msg->type))
	{
		return VPN_EINVAL;
	}
	payload = CTRL_PayloadSize(msg);
	if (CTRL_HEADER_SIZE + payload > cap)
	{
		return VPN_EINVAL;
	}
	out[0] = (uint8_t)msg->type;
	BYTES_PutU32(out + 1, msg->request_id);
	BYTES_PutU16(out + 5, (uint16_t)payload);
	p = out + CTRL_HEADER_SIZE;
	switch (msg->type)
	{
	case CTRL_CLIENT_AUTH:
		memcpy(p, msg->u.client_auth.client_pub, 32);
		memcpy(p + 32, msg->u.client_auth.sig, 64);
		break;
	case CTRL_TUN_CONFIG:
		if (VPN_OK != TUNCFG_Encode(&msg->u.tun_config, p, payload, &n))
		{
			return VPN_EINVAL;
		}
		break;
	case CTRL_REKEY:
	case CTRL_REKEY_ACK:
		p[0] = msg->u.rekey.new_key_id;
		memcpy(p + 1, msg->u.rekey.eph_pub, 32);
		break;
	case CTRL_UDP_PROBE:
	case CTRL_UDP_PROBE_PONG:
		BYTES_PutU64(p, msg->u.probe_nonce);
		break;
	case CTRL_FALLBACK_NOTICE:
	case CTRL_CLOSE:
		BYTES_PutU16(p, msg->u.reason);
		break;
	case CTRL_ERROR:
		BYTES_PutU16(p, msg->u.error.code);
		p[2] = msg->u.error.text_len;
		memcpy(p + 3, msg->u.error.text, msg->u.error.text_len);
		break;
	default:
		break;
	}
	*written = CTRL_HEADER_SIZE + payload;
	return VPN_OK;
}

int CTRL_Decode(const uint8_t* in, size_t len, ctrl_msg_t* out)
{
	const uint8_t* p = NULL;
	size_t payload = 0;

	if (NULL == in || NULL == out)
	{
		return VPN_EINVAL;
	}
	memset(out, 0, sizeof(*out));
	if (CTRL_HEADER_SIZE > len || !CTRL_IsKnownType(in[0]))
	{
		return VPN_EPROTO;
	}
	out->type = (ctrl_type_t)in[0];
	out->request_id = BYTES_GetU32(in + 1);
	payload = BYTES_GetU16(in + 5);
	if (CTRL_HEADER_SIZE + payload != len)
	{
		return VPN_EPROTO;
	}
	p = in + CTRL_HEADER_SIZE;
	switch (out->type)
	{
	case CTRL_TUN_CONFIG:
		return (VPN_OK == TUNCFG_Decode(p, payload, &out->u.tun_config)) ? VPN_OK : VPN_EPROTO;
	case CTRL_ERROR:
		if (3 > payload || (size_t)p[2] + 3 != payload)
		{
			return VPN_EPROTO;
		}
		out->u.error.code = BYTES_GetU16(p);
		out->u.error.text_len = p[2];
		memcpy(out->u.error.text, p + 3, p[2]);
		out->u.error.text[p[2]] = '\0';
		return VPN_OK;
	default:
		break;
	}
	if (CTRL_PayloadSize(out) != payload)
	{
		return VPN_EPROTO;
	}
	switch (out->type)
	{
	case CTRL_CLIENT_AUTH:
		memcpy(out->u.client_auth.client_pub, p, 32);
		memcpy(out->u.client_auth.sig, p + 32, 64);
		break;
	case CTRL_REKEY:
	case CTRL_REKEY_ACK:
		out->u.rekey.new_key_id = p[0];
		memcpy(out->u.rekey.eph_pub, p + 1, 32);
		break;
	case CTRL_UDP_PROBE:
	case CTRL_UDP_PROBE_PONG:
		out->u.probe_nonce = BYTES_GetU64(p);
		break;
	case CTRL_FALLBACK_NOTICE:
	case CTRL_CLOSE:
		out->u.reason = BYTES_GetU16(p);
		break;
	default:
		break;
	}
	return VPN_OK;
}

void CTRL_MakeError(ctrl_msg_t* msg, uint32_t request_id, ctrl_code_t code, const char* text)
{
	size_t len = 0;

	if (NULL == msg)
	{
		return;
	}
	memset(msg, 0, sizeof(*msg));
	msg->type = CTRL_ERROR;
	msg->request_id = request_id;
	msg->u.error.code = (uint16_t)code;
	if (NULL != text)
	{
		len = strlen(text);
		if (CTRL_MAX_ERROR_TEXT < len)
		{
			len = CTRL_MAX_ERROR_TEXT;
		}
		memcpy(msg->u.error.text, text, len);
	}
	msg->u.error.text[len] = '\0';
	msg->u.error.text_len = (uint8_t)len;
}

const char* CTRL_TypeName(int type)
{
	return CTRL_IsKnownType(type) ? CTRL_TYPE_NAMES[type] : CTRL_TYPE_NAMES[0];
}

const char* CTRL_CodeName(int code)
{
	if (CTRL_CODE_NORMAL > code || CTRL_CODE_REVOKED < code)
	{
		return "UNKNOWN";
	}
	return CTRL_CODE_NAMES[code];
}
