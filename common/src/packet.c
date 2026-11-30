#include "vpn/packet.h"

#include "vpn/error.h"

#include <stdlib.h>
#include <string.h>

struct packet_codec
{
	i_crypto_t crypto;
	session_keys_t* keys;
};

void PKT_EncodeHeader(const packet_header_t* hdr, uint8_t* out)
{
	int i = 0;

	out[0] = hdr->flags;
	out[1] = hdr->key_id;
	for (i = 0; 8 > i; ++i)
	{
		out[2 + i] = (uint8_t)(hdr->counter >> (56 - 8 * i));
	}
}

int PKT_DecodeHeader(const uint8_t* in, size_t len, packet_header_t* out)
{
	int i = 0;

	if (NULL == in || NULL == out)
	{
		return VPN_EINVAL;
	}
	if (PKT_HEADER_SIZE > len || 0 != (in[0] & PKT_FLAGS_RESERVED))
	{
		return VPN_EPROTO;
	}
	out->flags = in[0];
	out->key_id = in[1];
	out->counter = 0;
	for (i = 0; 8 > i; ++i)
	{
		out->counter = (out->counter << 8) | in[2 + i];
	}
	return VPN_OK;
}

bool PKT_IsTunnel(const packet_header_t* hdr)
{
	return 0 != (hdr->flags & PKT_FLAG_TUNNEL);
}

void PKT_MakeNonce(uint64_t counter, uint8_t* nonce)
{
	int i = 0;

	memset(nonce, 0, 4);
	for (i = 0; 8 > i; ++i)
	{
		nonce[4 + i] = (uint8_t)(counter >> (56 - 8 * i));
	}
}

packet_codec_t* PKT_Create(i_crypto_t crypto, session_keys_t* keys)
{
	packet_codec_t* codec = NULL;

	if (NULL == crypto.vtbl || NULL == keys)
	{
		return NULL;
	}
	codec = calloc(1, sizeof(*codec));
	if (NULL == codec)
	{
		return NULL;
	}
	codec->crypto = crypto;
	codec->keys = keys;
	return codec;
}

void PKT_Destroy(packet_codec_t* codec)
{
	free(codec);
}

int PKT_Seal(packet_codec_t* codec, packet_buffer_t* buf, uint8_t flags)
{
	packet_header_t hdr;
	uint8_t nonce[CRYPTO_NONCE_SIZE];
	const uint8_t* key = NULL;
	uint8_t* head = NULL;
	size_t plain_len = 0;
	int rc = VPN_OK;

	if (NULL == codec || NULL == buf || 0 != (flags & PKT_FLAGS_RESERVED))
	{
		return VPN_EINVAL;
	}
	if (PKT_HEADER_SIZE > BUF_Headroom(buf) || PKT_TAG_SIZE > BUF_Tailroom(buf))
	{
		return VPN_EINVAL;
	}
	rc = KEYS_NextSend(codec->keys, &hdr.key_id, &key, &hdr.counter);
	if (VPN_OK != rc)
	{
		return rc;
	}
	hdr.flags = flags;
	plain_len = buf->len;
	head = BUF_Push(buf, PKT_HEADER_SIZE);
	PKT_EncodeHeader(&hdr, head);
	PKT_MakeNonce(hdr.counter, nonce);
	rc = codec->crypto.vtbl->aead_seal(codec->crypto.self, head + PKT_HEADER_SIZE,
	                                   head + PKT_HEADER_SIZE, plain_len, head, PKT_HEADER_SIZE,
	                                   key, nonce);
	if (VPN_OK != rc)
	{
		(void)BUF_Pull(buf, PKT_HEADER_SIZE);
		return VPN_ECRYPTO;
	}
	(void)BUF_Put(buf, PKT_TAG_SIZE);
	return VPN_OK;
}

int PKT_Open(packet_codec_t* codec, packet_buffer_t* buf, uint64_t now_ms, packet_header_t* hdr)
{
	packet_header_t local;
	uint8_t nonce[CRYPTO_NONCE_SIZE];
	const uint8_t* key = NULL;
	replay_window_t* window = NULL;
	uint8_t* head = NULL;
	size_t ct_len = 0;
	int rc = VPN_OK;

	if (NULL == codec || NULL == buf)
	{
		return VPN_EINVAL;
	}
	if (NULL == hdr)
	{
		hdr = &local;
	}
	head = BUF_Data(buf);
	if (PKT_OVERHEAD > buf->len)
	{
		return VPN_EPROTO;
	}
	rc = PKT_DecodeHeader(head, buf->len, hdr);
	if (VPN_OK != rc)
	{
		return rc;
	}
	if (VPN_OK != KEYS_RecvKey(codec->keys, hdr->key_id, now_ms, &key, &window))
	{
		return VPN_ECRYPTO;
	}
	if (!REPLAY_Check(window, hdr->counter))
	{
		return VPN_ECRYPTO;
	}
	ct_len = buf->len - PKT_HEADER_SIZE;
	PKT_MakeNonce(hdr->counter, nonce);
	rc = codec->crypto.vtbl->aead_open(codec->crypto.self, head + PKT_HEADER_SIZE,
	                                   head + PKT_HEADER_SIZE, ct_len, head, PKT_HEADER_SIZE, key,
	                                   nonce);
	if (VPN_OK != rc)
	{
		return VPN_ECRYPTO;
	}
	REPLAY_Update(window, hdr->counter);
	KEYS_OnValidRecv(codec->keys, hdr->key_id, now_ms);
	(void)BUF_Pull(buf, PKT_HEADER_SIZE);
	(void)BUF_Trim(buf, ct_len - PKT_TAG_SIZE);
	return VPN_OK;
}
