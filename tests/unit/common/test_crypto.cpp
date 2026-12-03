#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/crypto.hpp"

#include <algorithm>
#include <string_view>

using namespace vpn;
using test::from_hex;

namespace
{

/** @brief Decodes hex into a fixed-size object with data() and size(). */
template <class T>
T fixed(std::string_view hex)
{
	const auto bytes = from_hex(hex);
	T out{};

	ASSERT_EQ(out.size(), bytes.size());
	std::copy(bytes.begin(), bytes.end(), out.data());
	return out;
}

struct HkdfVector
{
	std::string_view ikm;
	std::string_view salt;
	std::string_view info;
	std::string_view prk;
	std::string_view okm;
};

void check_hkdf(const HkdfVector& v)
{
	const auto expected = from_hex(v.okm);
	std::vector<std::uint8_t> okm(expected.size());
	crypto::SecretKey prk;

	ASSERT_EQ(Err::ok, crypto::hkdf_extract(from_hex(v.salt), from_hex(v.ikm), prk));
	ASSERT_BYTES_EQ(from_hex(v.prk), prk.span());
	ASSERT_EQ(Err::ok, crypto::hkdf_expand(prk, from_hex(v.info), okm));
	ASSERT_BYTES_EQ(expected, okm);
}

struct GcmVector
{
	std::string_view key;
	std::string_view nonce;
	std::string_view aad;
	std::string_view plain;
	std::string_view sealed; // ciphertext || tag
};

void check_gcm(const GcmVector& v)
{
	const auto plain = from_hex(v.plain);
	const auto aad = from_hex(v.aad);
	const auto nonce = fixed<crypto::Nonce>(v.nonce);
	const auto aead = crypto::Aead::create(fixed<crypto::SecretKey>(v.key));
	auto buffer = plain;

	ASSERT_TRUE(nullptr != aead);
	buffer.resize(plain.size() + crypto::TAG_SIZE);
	ASSERT_EQ(Err::ok, aead->seal(buffer, aad, nonce));
	ASSERT_BYTES_EQ(from_hex(v.sealed), buffer);
	ASSERT_EQ(Err::ok, aead->open(buffer, aad, nonce));
	ASSERT_BYTES_EQ(plain, std::span(buffer).first(plain.size()));
}

constexpr std::string_view GCM_KEY =
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";

} // namespace

// RFC 5869, appendix A.
TEST(hkdf_rfc5869_case_1)
{
	check_hkdf({ "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c",
	             "f0f1f2f3f4f5f6f7f8f9",
	             "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
	             "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
	             "34007208d5b887185865" });
}

TEST(hkdf_rfc5869_case_2)
{
	check_hkdf({ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	             "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	             "404142434445464748494a4b4c4d4e4f",
	             "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
	             "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	             "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
	             "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
	             "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
	             "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
	             "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
	             "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
	             "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
	             "cc30c58179ec3e87c14c01d5c1f3434f1d87" });
}

TEST(hkdf_rfc5869_case_3)
{
	check_hkdf({ "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
	             "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
	             "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
	             "9d201395faa4b61a96c8" });
}

TEST(hkdf_output_limits)
{
	const crypto::SecretKey prk;
	std::vector<std::uint8_t> out(crypto::HKDF_MAX_OUT + 1);

	ASSERT_EQ(Err::invalid, crypto::hkdf_expand(prk, {}, {}));
	ASSERT_EQ(Err::invalid, crypto::hkdf_expand(prk, {}, out));
	out.pop_back();
	ASSERT_EQ(Err::ok, crypto::hkdf_expand(prk, {}, out));
}

// The GCM specification (McGrew and Viega), test cases 13, 14 and 16.
TEST(gcm_known_answers)
{
	const std::string_view zero_key =
	    "0000000000000000000000000000000000000000000000000000000000000000";

	check_gcm({ zero_key, "000000000000000000000000", "", "", "530f8afbc74536b9a963b4f1c4cb738b" });
	check_gcm({ zero_key, "000000000000000000000000", "", "00000000000000000000000000000000",
	            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919" });
	check_gcm({ GCM_KEY, "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
	            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
	            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
	            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
	            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
	            "76fc6ece0f4e1768cddf8853bb2d551b" });
}

TEST(gcm_rejects_every_changed_byte_and_wipes)
{
	const auto aead = crypto::Aead::create(fixed<crypto::SecretKey>(GCM_KEY));
	const std::vector<std::uint8_t> aad{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	const std::vector<std::uint8_t> zeros(48);
	crypto::Nonce nonce{};
	std::vector<std::uint8_t> sealed(48, 7);

	ASSERT_EQ(Err::ok, aead->seal(sealed, aad, nonce));
	for (std::size_t i = 0; sealed.size() > i; ++i)
	{
		auto changed = sealed;

		changed[i] ^= 0x80;
		ASSERT_EQ(Err::crypto, aead->open(changed, aad, nonce));
		ASSERT_BYTES_EQ(zeros, changed);
	}
	for (std::size_t i = 0; aad.size() > i; ++i)
	{
		auto changed_aad = aad;
		auto copy = sealed;

		changed_aad[i] ^= 1;
		ASSERT_EQ(Err::crypto, aead->open(copy, changed_aad, nonce));
	}
	nonce[11] = 1;
	ASSERT_EQ(Err::crypto, aead->open(sealed, aad, nonce));
}

TEST(gcm_rejects_short_buffers)
{
	const auto aead = crypto::Aead::create(fixed<crypto::SecretKey>(GCM_KEY));
	std::vector<std::uint8_t> buffer(crypto::TAG_SIZE - 1);

	ASSERT_EQ(Err::invalid, aead->seal(buffer, {}, {}));
	ASSERT_EQ(Err::invalid, aead->open(buffer, {}, {}));
}

// RFC 7748 §6.1.
TEST(x25519_known_answer)
{
	crypto::SecretKey shared;

	ASSERT_EQ(Err::ok, crypto::x25519_shared(
	                       fixed<crypto::SecretKey>(
	                           "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
	                       fixed<crypto::PublicKey>(
	                           "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
	                       shared));
	ASSERT_BYTES_EQ(from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
	                shared.span());
}

TEST(x25519_agreement)
{
	crypto::SecretKey a;
	crypto::SecretKey b;
	crypto::SecretKey ab;
	crypto::SecretKey ba;
	crypto::PublicKey pub_a{};
	crypto::PublicKey pub_b{};

	ASSERT_EQ(Err::ok, crypto::x25519_keypair(a, pub_a));
	ASSERT_EQ(Err::ok, crypto::x25519_keypair(b, pub_b));
	ASSERT_EQ(Err::ok, crypto::x25519_shared(a, pub_b, ab));
	ASSERT_EQ(Err::ok, crypto::x25519_shared(b, pub_a, ba));
	ASSERT_BYTES_EQ(ab.span(), ba.span());
}

TEST(x25519_rejects_malicious_keys)
{
	const crypto::SecretKey zeros;
	crypto::SecretKey secret;
	crypto::SecretKey shared;
	crypto::PublicKey pub{};
	crypto::PublicKey bad{};

	ASSERT_EQ(Err::ok, crypto::x25519_keypair(secret, pub));
	shared.span()[0] = 1;
	ASSERT_EQ(Err::crypto, crypto::x25519_shared(secret, bad, shared));
	ASSERT_BYTES_EQ(zeros.span(), shared.span());
	bad[0] = 1;
	ASSERT_EQ(Err::crypto, crypto::x25519_shared(secret, bad, shared));
}

// RFC 8032 §7.1, test 1.
TEST(ed25519_public_known_answer)
{
	crypto::PublicKey pub{};

	ASSERT_EQ(Err::ok, crypto::ed25519_public(
	                       fixed<crypto::SecretKey>(
	                           "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
	                       pub));
	ASSERT_BYTES_EQ(from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
	                pub);
}

TEST(sha256_known_answer)
{
	const std::vector<std::uint8_t> abc{ 'a', 'b', 'c' };
	crypto::Hash out{};

	ASSERT_EQ(Err::ok, crypto::sha256(abc, out));
	ASSERT_BYTES_EQ(from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
	                out);
}

TEST(random_bytes_differ)
{
	crypto::Hash a{};
	crypto::Hash b{};

	ASSERT_EQ(Err::ok, crypto::random_bytes(a));
	ASSERT_EQ(Err::ok, crypto::random_bytes(b));
	ASSERT_TRUE(a != b);
}

TEST(secret_bytes_move_wipes_the_source)
{
	const crypto::SecretKey zeros;
	crypto::SecretKey a;

	a.span()[5] = 9;
	crypto::SecretKey b(std::move(a));
	ASSERT_EQ(9, b.span()[5]);
	ASSERT_BYTES_EQ(zeros.span(), a.span()); // NOLINT(bugprone-use-after-move): that is the test
	a = std::move(b);
	ASSERT_EQ(9, a.span()[5]);
	ASSERT_BYTES_EQ(zeros.span(), b.span()); // NOLINT(bugprone-use-after-move)
}
