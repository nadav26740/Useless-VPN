/**
 * @file openssl_ptr.hpp
 * @brief unique_ptr types for OpenSSL objects.
 */
#ifndef VPN_OPENSSL_PTR_HPP
#define VPN_OPENSSL_PTR_HPP

#include <memory>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

namespace vpn::ossl
{

/** Calls an OpenSSL free function. */
template <auto Free>
struct Deleter
{
	template <class T>
	void operator()(T* object) const noexcept
	{
		Free(object);
	}
};

using PkeyPtr = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY_free>>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, Deleter<EVP_PKEY_CTX_free>>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, Deleter<EVP_CIPHER_CTX_free>>;
using X509Ptr = std::unique_ptr<X509, Deleter<X509_free>>;
using SslCtxPtr = std::unique_ptr<SSL_CTX, Deleter<SSL_CTX_free>>;
using SslPtr = std::unique_ptr<SSL, Deleter<SSL_free>>;

} // namespace vpn::ossl

#endif // VPN_OPENSSL_PTR_HPP
