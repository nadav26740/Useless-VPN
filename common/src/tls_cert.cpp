#include "vpn/tls_cert.hpp"

namespace vpn
{

namespace
{

// Nobody checks the dates. Fixed ones don't reveal when the program started.
constexpr const char* NOT_BEFORE = "20000101000000Z";
constexpr const char* NOT_AFTER = "99991231235959Z"; // RFC 5280 §4.1.2.5: no expiration date
constexpr long VERSION_3 = 2;                        // how X.509 encodes version 3

} // namespace

std::optional<TlsCert> make_tls_cert(const crypto::SecretKey& seed) noexcept
{
	TlsCert out{ ossl::PkeyPtr(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(),
	                                                        crypto::SecretKey::size())),
		         ossl::X509Ptr(X509_new()) };
	X509* const cert = out.cert.get();

	// Ed25519 hashes by itself, so X509_sign gets no digest.
	if (nullptr == out.key || nullptr == cert || 1 != X509_set_version(cert, VERSION_3) ||
	    1 != ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) ||
	    1 != ASN1_TIME_set_string_X509(X509_getm_notBefore(cert), NOT_BEFORE) ||
	    1 != ASN1_TIME_set_string_X509(X509_getm_notAfter(cert), NOT_AFTER) ||
	    1 != X509_set_pubkey(cert, out.key.get()) || 0 >= X509_sign(cert, out.key.get(), nullptr))
	{
		return std::nullopt;
	}
	return out;
}

std::optional<crypto::PublicKey> tls_cert_key(const X509* cert) noexcept
{
	const EVP_PKEY* const key = (nullptr == cert) ? nullptr : X509_get0_pubkey(cert);
	crypto::PublicKey pub{};
	std::size_t len = pub.size();

	if (nullptr == key || 1 != EVP_PKEY_is_a(key, "ED25519") ||
	    1 != EVP_PKEY_get_raw_public_key(key, pub.data(), &len) || pub.size() != len)
	{
		return std::nullopt;
	}
	return pub;
}

} // namespace vpn
