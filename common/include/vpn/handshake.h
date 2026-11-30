/**
 * @file handshake.h
 * @brief ClientHello, ServerHello, HandshakeReject and HandshakeCodec (prefix HS_):
 *        SRD/docs/02-protocol.md §4.
 *
 * H = SHA256(ClientHello body (75 B) || ServerHello body bytes 0..106 (107 B, without sig_s)).
 * sig_s = Ed25519(host secret, "useless-vpn-v1 server hello" || H).
 * CLIENT_AUTH sig = Ed25519(client secret, "useless-vpn-v1 client auth" || H).
 *
 * The decoders check the type byte and the exact length only. Policy checks (version, clock skew,
 * known_hosts) are left to the caller; HS_ClockOk helps with the skew check.
 */
#ifndef VPN_HANDSHAKE_H
#define VPN_HANDSHAKE_H

#include "vpn/crypto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HS_TYPE_CLIENT_HELLO 0x01
#define HS_TYPE_SERVER_HELLO 0x02
#define HS_TYPE_REJECT 0x7F

#define HS_CLIENT_HELLO_SIZE 75
#define HS_SERVER_HELLO_SIZE 171
#define HS_SERVER_HELLO_SIGNED_SIZE 107 /**< ServerHello bytes covered by H (without sig_s). */
#define HS_REJECT_SIZE 3
#define HS_NONCE_SIZE 32

typedef struct
{
	uint16_t version;
	uint64_t unix_time;
	uint8_t nonce[HS_NONCE_SIZE];
	uint8_t eph_pub[CRYPTO_KX_PUB_SIZE];
} hs_client_hello_t;

typedef struct
{
	uint16_t version;
	uint64_t unix_time;
	uint8_t nonce[HS_NONCE_SIZE];
	uint8_t eph_pub[CRYPTO_KX_PUB_SIZE];
	uint8_t server_pub[CRYPTO_SIGN_PUB_SIZE];
	uint8_t sig[CRYPTO_SIG_SIZE];
} hs_server_hello_t;

/**
 * @brief Returns the type byte of a handshake body.
 * @param body Body bytes.
 * @param len Body length.
 * @return HS_TYPE_CLIENT_HELLO, HS_TYPE_SERVER_HELLO or HS_TYPE_REJECT; VPN_EPROTO for an empty
 *         body or another type.
 */
int HS_PeekType(const uint8_t* body, size_t len);

/**
 * @brief Encodes a ClientHello.
 * @param hello Fields.
 * @param out HS_CLIENT_HELLO_SIZE bytes.
 */
void HS_EncodeClientHello(const hs_client_hello_t* hello, uint8_t* out);

/**
 * @brief Decodes a ClientHello.
 * @param in Body.
 * @param len Body length.
 * @param out Receives the fields.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a wrong type or length.
 */
int HS_DecodeClientHello(const uint8_t* in, size_t len, hs_client_hello_t* out);

/**
 * @brief Encodes a ServerHello, including whatever is in hello->sig.
 * @param hello Fields.
 * @param out HS_SERVER_HELLO_SIZE bytes.
 */
void HS_EncodeServerHello(const hs_server_hello_t* hello, uint8_t* out);

/**
 * @brief Decodes a ServerHello.
 * @param in Body.
 * @param len Body length.
 * @param out Receives the fields.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a wrong type or length.
 */
int HS_DecodeServerHello(const uint8_t* in, size_t len, hs_server_hello_t* out);

/**
 * @brief Encodes a HandshakeReject.
 * @param code Error code (ctrl_code_t).
 * @param out HS_REJECT_SIZE bytes.
 */
void HS_EncodeReject(uint16_t code, uint8_t* out);

/**
 * @brief Decodes a HandshakeReject.
 * @param in Body.
 * @param len Body length.
 * @param code Receives the error code.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO for a wrong type or length.
 */
int HS_DecodeReject(const uint8_t* in, size_t len, uint16_t* code);

/**
 * @brief Computes H over the encoded ClientHello and the first 107 bytes of the ServerHello.
 * @param crypto Crypto implementation.
 * @param client_hello Encoded ClientHello, HS_CLIENT_HELLO_SIZE bytes.
 * @param server_hello Encoded ServerHello, at least HS_SERVER_HELLO_SIGNED_SIZE bytes.
 * @param h Receives H, CRYPTO_HASH_SIZE bytes.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ECRYPTO if hashing fails.
 */
int HS_TranscriptHash(i_crypto_t crypto, const uint8_t* client_hello, const uint8_t* server_hello,
                      uint8_t* h);

/**
 * @brief Server side: computes H and writes sig_s into bytes 107..170 of an encoded ServerHello.
 * @param crypto Crypto implementation.
 * @param server_hello Encoded ServerHello (HS_SERVER_HELLO_SIZE bytes); its sig_s is overwritten.
 * @param client_hello Encoded ClientHello.
 * @param host_secret Ed25519 secret key of the host, CRYPTO_SIGN_SECRET_SIZE bytes.
 * @param h Receives H.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ECRYPTO if hashing or signing fails.
 */
int HS_SignServerHello(i_crypto_t crypto, uint8_t* server_hello, const uint8_t* client_hello,
                       const uint8_t* host_secret, uint8_t* h);

/**
 * @brief Client side: computes H and verifies sig_s with the server_pub inside the ServerHello.
 *        The host-key (known_hosts) check is separate.
 * @param crypto Crypto implementation.
 * @param server_hello Encoded ServerHello, HS_SERVER_HELLO_SIZE bytes.
 * @param client_hello Encoded ClientHello.
 * @param h Receives H.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ECRYPTO for a bad signature.
 */
int HS_VerifyServerHello(i_crypto_t crypto, const uint8_t* server_hello, const uint8_t* client_hello,
                         uint8_t* h);

/**
 * @brief Client side: signs "useless-vpn-v1 client auth" || H for CLIENT_AUTH.
 * @param crypto Crypto implementation.
 * @param h Transcript hash.
 * @param client_secret Ed25519 secret key of the client.
 * @param sig Receives the signature, CRYPTO_SIG_SIZE bytes.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ECRYPTO if signing fails.
 */
int HS_SignClientAuth(i_crypto_t crypto, const uint8_t* h, const uint8_t* client_secret,
                      uint8_t* sig);

/**
 * @brief Server side: verifies a CLIENT_AUTH signature over "useless-vpn-v1 client auth" || H.
 * @param crypto Crypto implementation.
 * @param h Transcript hash.
 * @param client_pub Ed25519 public key from CLIENT_AUTH.
 * @param sig Signature from CLIENT_AUTH.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_ECRYPTO for a bad signature.
 */
int HS_VerifyClientAuth(i_crypto_t crypto, const uint8_t* h, const uint8_t* client_pub,
                        const uint8_t* sig);

/**
 * @brief Tells whether two UTC Unix times are within CLOCK_SKEW_MAX (10 s) of each other.
 * @param peer_time Time from the peer's hello.
 * @param now Local time.
 * @return true when |peer_time - now| <= 10.
 */
bool HS_ClockOk(uint64_t peer_time, uint64_t now);

#endif /* VPN_HANDSHAKE_H */
