/**
 * @file tls_cert.hpp
 * @brief The self-signed Ed25519 certificates of the TLS login (SRD/docs/02-protocol.md §4.1).
 */
#ifndef VPN_TLS_CERT_HPP
#define VPN_TLS_CERT_HPP

#include "vpn/crypto.hpp"
#include "vpn/openssl_ptr.hpp"

#include <optional>

namespace vpn
{

/** A private key and the certificate for it. OpenSSL wipes the key when it frees it. */
struct TlsCert
{
	ossl::PkeyPtr key;
	ossl::X509Ptr cert;
};

/**
 * @brief Makes the certificate of a host or client key. The same seed always gives the same
 *        certificate, so it reveals nothing but the public key.
 * @param seed Ed25519 seed.
 * @return The key and its certificate, or nullopt when OpenSSL fails.
 */
std::optional<TlsCert> make_tls_cert(const crypto::SecretKey& seed) noexcept;

/**
 * @brief Reads the Ed25519 public key in a certificate.
 * @param cert Certificate, may be nullptr.
 * @return The key, or nullopt when there is no certificate or its key has another type.
 */
std::optional<crypto::PublicKey> tls_cert_key(const X509* cert) noexcept;

} // namespace vpn

#endif // VPN_TLS_CERT_HPP
