#include "vpn/framing.h"

#include "bytes.h"
#include "vpn/error.h"
#include "vpn/protocol.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

struct tcp_framer
{
	uint8_t prefix[FRAME_TCP_PREFIX];
	size_t prefix_have;
	size_t body_len;
	size_t body_have;
	bool failed;
	uint8_t body[VPN_MAX_FRAME_BODY];
};

/** @brief True for a valid TCP frame length. */
static bool FRAME_ValidLen(size_t len);

static bool FRAME_ValidLen(size_t len)
{
	return 1 <= len && VPN_MAX_FRAME_BODY >= len;
}

tcp_framer_t* FRAME_TcpCreate(void)
{
	return calloc(1, sizeof(tcp_framer_t));
}

void FRAME_TcpDestroy(tcp_framer_t* framer)
{
	free(framer);
}

void FRAME_TcpReset(tcp_framer_t* framer)
{
	if (NULL != framer)
	{
		framer->prefix_have = 0;
		framer->body_len = 0;
		framer->body_have = 0;
		framer->failed = false;
	}
}

int FRAME_TcpFeed(tcp_framer_t* framer, uint8_t* data, size_t len, frame_body_cb_t cb, void* ctx)
{
	int rc = 0;

	if (NULL == framer || (NULL == data && 0 != len) || NULL == cb)
	{
		return VPN_EINVAL;
	}
	if (framer->failed)
	{
		return VPN_EPROTO;
	}
	while (0 < len)
	{
		if (FRAME_TCP_PREFIX > framer->prefix_have)
		{
			if (0 == framer->prefix_have && FRAME_TCP_PREFIX <= len)
			{
				size_t body_len = BYTES_GetU16(data);

				if (!FRAME_ValidLen(body_len))
				{
					framer->failed = true;
					return VPN_EPROTO;
				}
				if (len - FRAME_TCP_PREFIX >= body_len)
				{
					/* Whole frame in this read: hand it out without copying. */
					rc = cb(ctx, data + FRAME_TCP_PREFIX, body_len);
					if (0 != rc)
					{
						return rc;
					}
					data += FRAME_TCP_PREFIX + body_len;
					len -= FRAME_TCP_PREFIX + body_len;
					continue;
				}
			}
			framer->prefix[framer->prefix_have++] = *data++;
			--len;
			if (FRAME_TCP_PREFIX == framer->prefix_have)
			{
				framer->body_len = BYTES_GetU16(framer->prefix);
				framer->body_have = 0;
				if (!FRAME_ValidLen(framer->body_len))
				{
					framer->failed = true;
					return VPN_EPROTO;
				}
			}
			continue;
		}
		{
			size_t take = framer->body_len - framer->body_have;

			if (take > len)
			{
				take = len;
			}
			memcpy(framer->body + framer->body_have, data, take);
			framer->body_have += take;
			data += take;
			len -= take;
		}
		if (framer->body_have == framer->body_len)
		{
			framer->prefix_have = 0;
			rc = cb(ctx, framer->body, framer->body_len);
			if (0 != rc)
			{
				return rc;
			}
		}
	}
	return VPN_OK;
}

int FRAME_TcpEncapsulate(packet_buffer_t* buf)
{
	uint8_t* head = NULL;
	size_t body_len = 0;

	if (NULL == buf || !FRAME_ValidLen(buf->len))
	{
		return VPN_EINVAL;
	}
	body_len = buf->len;
	head = BUF_Push(buf, FRAME_TCP_PREFIX);
	if (NULL == head)
	{
		return VPN_EINVAL;
	}
	BYTES_PutU16(head, (uint16_t)body_len);
	return VPN_OK;
}

int FRAME_UdpEncapsulate(packet_buffer_t* buf, uint32_t session_id)
{
	uint8_t* head = NULL;

	if (NULL == buf)
	{
		return VPN_EINVAL;
	}
	head = BUF_Push(buf, FRAME_UDP_PREFIX);
	if (NULL == head)
	{
		return VPN_EINVAL;
	}
	BYTES_PutU32(head, session_id);
	return VPN_OK;
}

int FRAME_UdpDecapsulate(packet_buffer_t* buf, uint32_t* session_id)
{
	if (NULL == buf || NULL == session_id)
	{
		return VPN_EINVAL;
	}
	if (FRAME_UDP_PREFIX > buf->len)
	{
		return VPN_EPROTO;
	}
	*session_id = BYTES_GetU32(BUF_Data(buf));
	(void)BUF_Pull(buf, FRAME_UDP_PREFIX);
	return VPN_OK;
}
