#include "vpn/crypto.hpp"

#include <algorithm>
#include <limits>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <vector>

namespace vpn::crypto
{

namespace
{

constexpr std::size_t MAX_INT_LEN = static_cast<std::size_t>(std::numeric_limits<int>::max());

/** @brief HMAC-SHA256 into exactly HASH_SIZE bytes. */
bool hmac(ByteView key, ByteView data, std::uint8_t* out) noexcept
{
	unsigned int len = 0;

	return MAX_INT_LEN >= key.size() &&
	       nullptr != HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(),
	                       data.size(), out, &len) &&
	       HASH_SIZE == len;
}

/** @brief Public key of a raw private key (X25519 or Ed25519). */
bool raw_public(int type, const SecretKey& secret, PublicKey& pub) noexcept
{
	const ossl::PkeyPtr key(
	    EVP_PKEY_new_raw_private_key(type, nullptr, secret.data(), SecretKey::size()));
	std::size_t len = pub.size();

	return nullptr != key && 1 == EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &len) &&
	       pub.size() == len;
}

} // namespace

Err random_bytes(std::span<std::uint8_t> out) noexcept
{
	if (MAX_INT_LEN < out.size())
	{
		wipe(out);
		return Err::invalid;
	}
	if (1 != RAND_bytes(out.data(), static_cast<int>(out.size())))
	{
		wipe(out);
		return Err::crypto;
	}
	return Err::ok;
}

Err sha256(ByteView in, Hash& out) noexcept
{
	unsigned int len = 0;

	if (1 != EVP_Digest(in.data(), in.size(), out.data(), &len, EVP_sha256(), nullptr) ||
	    out.size() != len)
	{
		return Err::crypto;
	}
	return Err::ok;
}

Err hkdf_extract(ByteView salt, ByteView ikm, SecretKey& prk) noexcept
{
	static constexpr std::array<std::uint8_t, HASH_SIZE> ZERO_SALT{};

	if (!hmac(salt.empty() ? ByteView(ZERO_SALT) : salt, ikm, prk.data()))
	{
		prk.clear();
		return Err::crypto;
	}
	return Err::ok;
}

Err hkdf_expand(const SecretKey& prk, ByteView info, std::span<std::uint8_t> out)
{
	SecretKey block;
	std::vector<std::uint8_t> input;
	std::size_t done = 0;

	if (out.empty() || HKDF_MAX_OUT < out.size())
	{
		wipe(out);
		return Err::invalid;
	}
	input.reserve(HASH_SIZE + info.size() + 1);
	for (std::uint8_t counter = 1; out.size() > done; ++counter)
	{
		const std::size_t take = std::min(out.size() - done, HASH_SIZE);

		input.clear();
		if (1 < counter)
		{
			input.insert(input.end(), block.span().begin(), block.span().end());
		}
		input.insert(input.end(), info.begin(), info.end());
		input.push_back(counter);
		if (!hmac(prk.span(), input, block.data()))
		{
			wipe(input);
			wipe(out);
			return Err::crypto;
		}
		std::copy_n(block.data(), take, out.begin() + static_cast<std::ptrdiff_t>(done));
		done += take;
	}
	wipe(input);
	return Err::ok;
}

Err x25519_keypair(SecretKey& secret, PublicKey& pub) noexcept
{
	if (Err::ok != random_bytes(secret.span()) || !raw_public(EVP_PKEY_X25519, secret, pub))
	{
		secret.clear();
		return Err::crypto;
	}
	return Err::ok;
}

Err x25519_shared(const SecretKey& secret, const PublicKey& peer, SecretKey& shared) noexcept
{
	const ossl::PkeyPtr own(
	    EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret.data(), SecretKey::size()));
	const ossl::PkeyPtr other(
	    EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer.data(), peer.size()));
	const ossl::PkeyCtxPtr ctx(nullptr == own ? nullptr : EVP_PKEY_CTX_new(own.get(), nullptr));
	std::size_t len = SecretKey::size();

	// EVP_PKEY_derive fails by itself when the result is all zeros.
	if (nullptr == ctx || nullptr == other || 1 != EVP_PKEY_derive_init(ctx.get()) ||
	    1 != EVP_PKEY_derive_set_peer(ctx.get(), other.get()) ||
	    1 != EVP_PKEY_derive(ctx.get(), shared.data(), &len) || SecretKey::size() != len)
	{
		shared.clear();
		return Err::crypto;
	}
	return Err::ok;
}

Err ed25519_public(const SecretKey& seed, PublicKey& pub) noexcept
{
	return raw_public(EVP_PKEY_ED25519, seed, pub) ? Err::ok : Err::crypto;
}

Aead::Aead(Token /*token*/) noexcept
    : seal_ctx_(EVP_CIPHER_CTX_new()), open_ctx_(EVP_CIPHER_CTX_new())
{
}

std::unique_ptr<Aead> Aead::create(const SecretKey& key)
{
	auto aead = std::make_unique<Aead>(Token{});

	// GCM's default nonce length is already NONCE_SIZE.
	if (nullptr == aead->seal_ctx_ || nullptr == aead->open_ctx_ ||
	    1 != EVP_EncryptInit_ex(aead->seal_ctx_.get(), EVP_aes_256_gcm(), nullptr, key.data(),
	                            nullptr) ||
	    1 != EVP_DecryptInit_ex(aead->open_ctx_.get(), EVP_aes_256_gcm(), nullptr, key.data(),
	                            nullptr))
	{
		return nullptr;
	}
	return aead;
}

Err Aead::seal(std::span<std::uint8_t> buffer, ByteView aad, const Nonce& nonce) noexcept
{
	EVP_CIPHER_CTX* const ctx = seal_ctx_.get();
	int len = 0;

	if (TAG_SIZE > buffer.size() || MAX_INT_LEN < buffer.size() || MAX_INT_LEN < aad.size())
	{
		return Err::invalid;
	}
	const std::span<std::uint8_t> text = buffer.first(buffer.size() - TAG_SIZE);
	const std::span<std::uint8_t> tag = buffer.last(TAG_SIZE);

	if (1 != EVP_EncryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce.data()) ||
	    1 != EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) ||
	    1 != EVP_EncryptUpdate(ctx, text.data(), &len, text.data(), static_cast<int>(text.size())) ||
	    1 != EVP_EncryptFinal_ex(ctx, tag.data(), &len) ||
	    1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TAG_SIZE), tag.data()))
	{
		wipe(buffer);
		return Err::crypto;
	}
	return Err::ok;
}

Err Aead::open(std::span<std::uint8_t> buffer, ByteView aad, const Nonce& nonce) noexcept
{
	EVP_CIPHER_CTX* const ctx = open_ctx_.get();
	std::array<std::uint8_t, TAG_SIZE> unused{};
	int len = 0;

	if (TAG_SIZE > buffer.size() || MAX_INT_LEN < buffer.size() || MAX_INT_LEN < aad.size())
	{
		return Err::invalid;
	}
	const std::span<std::uint8_t> text = buffer.first(buffer.size() - TAG_SIZE);
	const std::span<std::uint8_t> tag = buffer.last(TAG_SIZE);

	if (1 != EVP_DecryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce.data()) ||
	    1 != EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size())) ||
	    1 != EVP_DecryptUpdate(ctx, text.data(), &len, text.data(), static_cast<int>(text.size())) ||
	    1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(TAG_SIZE),
	                             tag.data()) ||
	    1 != EVP_DecryptFinal_ex(ctx, unused.data(), &len))
	{
		wipe(buffer);
		return Err::crypto;
	}
	return Err::ok;
}

} // namespace vpn::crypto
