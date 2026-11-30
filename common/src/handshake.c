#include "vpn/handshake.h"

#include "bytes.h"
#include "vpn/error.h"
#include "vpn/protocol.h"

#include <string.h>

/** @brief Signs label || h. */
static int HS_SignLabeled(i_crypto_t crypto, const char* label, const uint8_t* h,
                          const uint8_t* secret, uint8_t* sig);
/** @brief Verifies a signature over label || h. */
static bool HS_VerifyLabeled(i_crypto_t crypto, const char* label, const uint8_t* h,
                             const uint8_t* pub, const uint8_t* sig);

static int HS_SignLabeled(i_crypto_t crypto, const char* label, const uint8_t* h,
                          const uint8_t* secret, uint8_t* sig)
{
	uint8_t msg[64 + CRYPTO_HASH_SIZE];
	size_t n = strlen(label);

	memcpy(msg, label, n);
	memcpy(msg + n, h, CRYPTO_HASH_SIZE);
	return crypto.vtbl->sign(crypto.self, sig, msg, n + CRYPTO_HASH_SIZE, secret);
}

static bool HS_VerifyLabeled(i_crypto_t crypto, const char* label, const uint8_t* h,
                             const uint8_t* pub, const uint8_t* sig)
{
	uint8_t msg[64 + CRYPTO_HASH_SIZE];
	size_t n = strlen(label);

	memcpy(msg, label, n);
	memcpy(msg + n, h, CRYPTO_HASH_SIZE);
	return crypto.vtbl->verify(crypto.self, sig, msg, n + CRYPTO_HASH_SIZE, pub);
}

int HS_PeekType(const uint8_t* body, size_t len)
{
	if (NULL == body || 0 == len)
	{
		return VPN_EPROTO;
	}
	if (HS_TYPE_CLIENT_HELLO == body[0] || HS_TYPE_SERVER_HELLO == body[0] ||
	    HS_TYPE_REJECT == body[0])
	{
		return body[0];
	}
	return VPN_EPROTO;
}

void HS_EncodeClientHello(const hs_client_hello_t* hello, uint8_t* out)
{
	out[0] = HS_TYPE_CLIENT_HELLO;
	BYTES_PutU16(out + 1, hello->version);
	BYTES_PutU64(out + 3, hello->unix_time);
	memcpy(out + 11, hello->nonce, HS_NONCE_SIZE);
	memcpy(out + 43, hello->eph_pub, CRYPTO_KX_PUB_SIZE);
}

int HS_DecodeClientHello(const uint8_t* in, size_t len, hs_client_hello_t* out)
{
	if (NULL == in || NULL == out)
	{
		return VPN_EINVAL;
	}
	if (HS_CLIENT_HELLO_SIZE != len || HS_TYPE_CLIENT_HELLO != in[0])
	{
		return VPN_EPROTO;
	}
	out->version = BYTES_GetU16(in + 1);
	out->unix_time = BYTES_GetU64(in + 3);
	memcpy(out->nonce, in + 11, HS_NONCE_SIZE);
	memcpy(out->eph_pub, in + 43, CRYPTO_KX_PUB_SIZE);
	return VPN_OK;
}

void HS_EncodeServerHello(const hs_server_hello_t* hello, uint8_t* out)
{
	out[0] = HS_TYPE_SERVER_HELLO;
	BYTES_PutU16(out + 1, hello->version);
	BYTES_PutU64(out + 3, hello->unix_time);
	memcpy(out + 11, hello->nonce, HS_NONCE_SIZE);
	memcpy(out + 43, hello->eph_pub, CRYPTO_KX_PUB_SIZE);
	memcpy(out + 75, hello->server_pub, CRYPTO_SIGN_PUB_SIZE);
	memcpy(out + 107, hello->sig, CRYPTO_SIG_SIZE);
}

int HS_DecodeServerHello(const uint8_t* in, size_t len, hs_server_hello_t* out)
{
	if (NULL == in || NULL == out)
	{
		return VPN_EINVAL;
	}
	if (HS_SERVER_HELLO_SIZE != len || HS_TYPE_SERVER_HELLO != in[0])
	{
		return VPN_EPROTO;
	}
	out->version = BYTES_GetU16(in + 1);
	out->unix_time = BYTES_GetU64(in + 3);
	memcpy(out->nonce, in + 11, HS_NONCE_SIZE);
	memcpy(out->eph_pub, in + 43, CRYPTO_KX_PUB_SIZE);
	memcpy(out->server_pub, in + 75, CRYPTO_SIGN_PUB_SIZE);
	memcpy(out->sig, in + 107, CRYPTO_SIG_SIZE);
	return VPN_OK;
}

void HS_EncodeReject(uint16_t code, uint8_t* out)
{
	out[0] = HS_TYPE_REJECT;
	BYTES_PutU16(out + 1, code);
}

int HS_DecodeReject(const uint8_t* in, size_t len, uint16_t* code)
{
	if (NULL == in || NULL == code)
	{
		return VPN_EINVAL;
	}
	if (HS_REJECT_SIZE != len || HS_TYPE_REJECT != in[0])
	{
		return VPN_EPROTO;
	}
	*code = BYTES_GetU16(in + 1);
	return VPN_OK;
}

int HS_TranscriptHash(i_crypto_t crypto, const uint8_t* client_hello, const uint8_t* server_hello,
                      uint8_t* h)
{
	uint8_t transcript[HS_CLIENT_HELLO_SIZE + HS_SERVER_HELLO_SIGNED_SIZE];

	if (NULL == crypto.vtbl || NULL == client_hello || NULL == server_hello || NULL == h)
	{
		return VPN_EINVAL;
	}
	memcpy(transcript, client_hello, HS_CLIENT_HELLO_SIZE);
	memcpy(transcript + HS_CLIENT_HELLO_SIZE, server_hello, HS_SERVER_HELLO_SIGNED_SIZE);
	if (VPN_OK != crypto.vtbl->sha256(crypto.self, h, transcript, sizeof(transcript)))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

int HS_SignServerHello(i_crypto_t crypto, uint8_t* server_hello, const uint8_t* client_hello,
                       const uint8_t* host_secret, uint8_t* h)
{
	int rc = VPN_OK;

	if (NULL == server_hello || NULL == host_secret)
	{
		return VPN_EINVAL;
	}
	rc = HS_TranscriptHash(crypto, client_hello, server_hello, h);
	if (VPN_OK != rc)
	{
		return rc;
	}
	if (VPN_OK != HS_SignLabeled(crypto, VPN_LABEL_SERVER_HELLO, h, host_secret,
	                             server_hello + HS_SERVER_HELLO_SIGNED_SIZE))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

int HS_VerifyServerHello(i_crypto_t crypto, const uint8_t* server_hello, const uint8_t* client_hello,
                         uint8_t* h)
{
	int rc = HS_TranscriptHash(crypto, client_hello, server_hello, h);

	if (VPN_OK != rc)
	{
		return rc;
	}
	if (!HS_VerifyLabeled(crypto, VPN_LABEL_SERVER_HELLO, h, server_hello + 75,
	                      server_hello + HS_SERVER_HELLO_SIGNED_SIZE))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

int HS_SignClientAuth(i_crypto_t crypto, const uint8_t* h, const uint8_t* client_secret,
                      uint8_t* sig)
{
	if (NULL == crypto.vtbl || NULL == h || NULL == client_secret || NULL == sig)
	{
		return VPN_EINVAL;
	}
	if (VPN_OK != HS_SignLabeled(crypto, VPN_LABEL_CLIENT_AUTH, h, client_secret, sig))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

int HS_VerifyClientAuth(i_crypto_t crypto, const uint8_t* h, const uint8_t* client_pub,
                        const uint8_t* sig)
{
	if (NULL == crypto.vtbl || NULL == h || NULL == client_pub || NULL == sig)
	{
		return VPN_EINVAL;
	}
	if (!HS_VerifyLabeled(crypto, VPN_LABEL_CLIENT_AUTH, h, client_pub, sig))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

bool HS_ClockOk(uint64_t peer_time, uint64_t now)
{
	uint64_t diff = (peer_time > now) ? peer_time - now : now - peer_time;

	return VPN_CLOCK_SKEW_MAX_S >= diff;
}
