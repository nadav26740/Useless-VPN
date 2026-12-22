#include "vpn/key_exchange.hpp"

#include "vpn/openssl_ptr.hpp"

#include <array>
#include <openssl/err.h>
#include <openssl/ssl.h>

namespace vpn
{

namespace
{

constexpr std::array MODES{ PostQuantum::optional, PostQuantum::required, PostQuantum::off };

/** @brief Asks OpenSSL, which refuses a group list with a name it doesn't know. */
bool find_ml_kem() noexcept
{
	const ossl::SslCtxPtr ctx(SSL_CTX_new(TLS_method()));
	const bool found = nullptr != ctx && 1 == SSL_CTX_set1_groups_list(ctx.get(), "X25519MLKEM768");

	ERR_clear_error();
	return found;
}

} // namespace

const char* to_string(KeyExchange exchange) noexcept
{
	return (KeyExchange::x25519mlkem768 == exchange) ? "x25519mlkem768" : "x25519";
}

const char* to_string(PostQuantum mode) noexcept
{
	switch (mode)
	{
	case PostQuantum::optional:
		return "optional";
	case PostQuantum::required:
		return "required";
	case PostQuantum::off:
		return "off";
	}
	return "unknown";
}

std::optional<PostQuantum> parse_post_quantum(std::string_view name) noexcept
{
	for (const PostQuantum mode : MODES)
	{
		if (to_string(mode) == name)
		{
			return mode;
		}
	}
	return std::nullopt;
}

bool ml_kem_available() noexcept
{
	static const bool available = find_ml_kem();

	return available;
}

const char* post_quantum_problem(PostQuantum mode, bool ml_kem) noexcept
{
	if (ml_kem || PostQuantum::off == mode)
	{
		return nullptr;
	}
	return (PostQuantum::required == mode)
	           ? "post_quantum = required needs OpenSSL 3.5 or later, for ML-KEM"
	           : "no post-quantum key exchange: it needs OpenSSL 3.5 or later (post_quantum = "
	             "optional)";
}

} // namespace vpn
