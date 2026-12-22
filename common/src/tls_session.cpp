#include "vpn/tls_session.hpp"

#include "vpn/protocol.hpp"
#include "vpn/tls_cert.hpp"

#include <algorithm>
#include <array>
#include <openssl/err.h>
#include <utility>

namespace vpn
{

namespace
{

using BioPtr = std::unique_ptr<BIO, ossl::Deleter<BIO_free>>;

constexpr long MAX_CERT_BYTES = 4096; // ours are far smaller, and strangers can send them too

/** Every protocol version, newest first. */
constexpr std::array VERSIONS{ proto::Version::v3, proto::Version::v2 };

constexpr std::size_t ALPN_ENTRY_SIZE = 1 + proto::alpn(proto::Version::v2).size();

/** The ALPN names of VERSIONS as a TLS list: for each one a length byte, then the name. */
constexpr auto ALPN_LIST = []
{
	std::array<std::uint8_t, VERSIONS.size() * ALPN_ENTRY_SIZE> list{};
	auto* out = list.begin();

	for (const proto::Version version : VERSIONS)
	{
		const std::string_view name = proto::alpn(version);

		*out++ = static_cast<std::uint8_t>(name.size());
		out = std::copy(name.begin(), name.end(), out);
	}
	return list;
}();

/** @return The TLS list of the versions up to newest: ALPN_LIST, or its end. */
std::span<const std::uint8_t> alpn_list(proto::Version newest) noexcept
{
	const auto* const first = std::ranges::find(VERSIONS, newest);

	return std::span(ALPN_LIST).subspan(static_cast<std::size_t>(first - VERSIONS.begin()) *
	                                    ALPN_ENTRY_SIZE);
}

/**
 * @brief Empties this thread's OpenSSL error queue, which SSL_get_error() needs before each call.
 *        ERR_clear_error() wipes every slot of the queue even when it is empty, which made it the
 *        costliest call per TLS record, so the queue is checked first.
 */
void clear_errors() noexcept
{
	if (0 != ERR_peek_error())
	{
		ERR_clear_error();
	}
}

/** @return The version both sides agreed on, or nullopt if it is none of those up to newest. */
std::optional<proto::Version> agreed_version(const SSL* ssl, proto::Version newest) noexcept
{
	const unsigned char* name = nullptr;
	unsigned int len = 0;

	SSL_get0_alpn_selected(ssl, &name, &len);
	for (const proto::Version version : VERSIONS)
	{
		const std::string_view own = proto::alpn(version);

		if (newest >= version && std::equal(own.begin(), own.end(), name, name + len))
		{
			return version;
		}
	}
	return std::nullopt;
}

/**
 * @brief The groups of SRD/docs/02-protocol.md §4.1, always by name: OpenSSL's DEFAULT keyword loses
 *        the order of preference (CVE-2026-2673).
 * @return An OpenSSL group list, or nullptr when the mode is impossible.
 */
const char* group_list(TlsRole role, const TlsOptions& options) noexcept
{
	if (PostQuantum::off == options.post_quantum ||
	    (PostQuantum::optional == options.post_quantum && !options.ml_kem))
	{
		return "X25519";
	}
	if (!options.ml_kem)
	{
		return nullptr;
	}
	if (PostQuantum::required == options.post_quantum)
	{
		return "X25519MLKEM768";
	}
	// Client: '*' sends a key share for both, so either choice of the server costs no round trip.
	// Server: '/' puts X25519MLKEM768 first whatever the client's order is. With ':' a client that
	// lists X25519 first would get that one.
	return (TlsRole::client == role) ? "*X25519MLKEM768:*X25519" : "X25519MLKEM768/X25519";
}

/** @return The key exchange of a handshake that has got that far, or nullopt for any other group. */
std::optional<KeyExchange> agreed_key_exchange(SSL* ssl) noexcept
{
	constexpr long X25519MLKEM768 = 0x11EC; // RFC 10024. OpenSSL has no NID for it

	switch (SSL_get_negotiated_group(ssl))
	{
	case NID_X25519:
		return KeyExchange::x25519;
	case TLSEXT_nid_unknown | X25519MLKEM768:
		return KeyExchange::x25519mlkem768;
	default:
		return std::nullopt;
	}
}

/** @brief Applies SRD/docs/02-protocol.md §4.1, except for the certificate check. */
bool configure(SSL_CTX* ctx, TlsRole role, const TlsCert& own, const TlsOptions& tls) noexcept
{
	const std::span<const std::uint8_t> protocols = alpn_list(tls.newest);
	const char* const groups = group_list(role, tls);
	std::uint64_t options = SSL_OP_NO_TICKET;

#ifdef SSL_OP_NO_RX_CERTIFICATE_COMPRESSION // OpenSSL 3.2: don't let strangers make us decompress
	options |= SSL_OP_NO_RX_CERTIFICATE_COMPRESSION | SSL_OP_NO_TX_CERTIFICATE_COMPRESSION;
#endif
	SSL_CTX_set_options(ctx, options);
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_mode(ctx, SSL_MODE_NO_AUTO_CHAIN); // send exactly one certificate
	SSL_CTX_set_max_cert_list(ctx, MAX_CERT_BYTES);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);

	// SSL_CTX_set_alpn_protos is the one that returns 0 on success.
	return nullptr != groups && 1 == SSL_CTX_set1_groups_list(ctx, groups) &&
	       1 == SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) &&
	       1 == SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) &&
	       1 == SSL_CTX_set_num_tickets(ctx, 0) && 1 == SSL_CTX_set_max_early_data(ctx, 0) &&
	       0 == SSL_CTX_set_alpn_protos(ctx, protocols.data(),
	                                    static_cast<unsigned int>(protocols.size())) &&
	       1 == SSL_CTX_use_certificate(ctx, own.cert.get()) &&
	       1 == SSL_CTX_use_PrivateKey(ctx, own.key.get());
}

} // namespace

TlsContext::TlsContext(Token /*token*/, TlsRole role, proto::Version newest,
                       ossl::SslCtxPtr ctx) noexcept
    : role_(role), newest_(newest), ctx_(std::move(ctx))
{
}

std::unique_ptr<TlsContext> TlsContext::create(TlsRole role, const crypto::SecretKey& seed,
                                               const TlsOptions& options)
{
	const auto own = make_tls_cert(seed);
	ossl::SslCtxPtr ctx(
	    SSL_CTX_new((TlsRole::client == role) ? TLS_client_method() : TLS_server_method()));

	if (!own || nullptr == ctx || !configure(ctx.get(), role, *own, options))
	{
		return nullptr;
	}
	SSL_CTX_set_cert_verify_callback(ctx.get(), TlsSession::verify_callback, nullptr);
	SSL_CTX_set_alpn_select_cb(ctx.get(), TlsSession::select_alpn, nullptr);
	return std::make_unique<TlsContext>(Token{}, role, options.newest, std::move(ctx));
}

TlsSession::TlsSession(Token /*token*/, ossl::SslPtr ssl, proto::Version newest,
                       const std::optional<crypto::PublicKey>& host_key) noexcept
    : newest_(newest), expected_key_(host_key), ssl_(std::move(ssl))
{
}

std::unique_ptr<TlsSession> TlsSession::create(const TlsContext& context,
                                               const std::optional<crypto::PublicKey>& host_key)
{
	ossl::SslPtr ssl(SSL_new(context.ctx_.get()));
	BioPtr in(BIO_new(BIO_s_mem()));
	BioPtr out(BIO_new(BIO_s_mem()));

	if (nullptr == ssl || nullptr == in || nullptr == out)
	{
		return nullptr;
	}
	SSL_set_bio(ssl.get(), in.release(), out.release());
	if (TlsRole::client == context.role_)
	{
		SSL_set_connect_state(ssl.get());
	}
	else
	{
		SSL_set_accept_state(ssl.get());
	}

	auto session =
	    std::make_unique<TlsSession>(Token{}, std::move(ssl), context.newest_, host_key);

	return (1 == SSL_set_app_data(session->ssl_.get(), session.get())) ? std::move(session)
	                                                                   : nullptr;
}

/** @brief Server: picks the newest version that both sides know. */
int TlsSession::select_alpn(SSL* ssl, const unsigned char** out, unsigned char* out_len,
                            const unsigned char* in, unsigned int in_len, void* /*unused*/) noexcept
{
	const auto* const session = static_cast<const TlsSession*>(SSL_get_app_data(ssl));
	const std::span<const std::uint8_t> own = alpn_list(session->newest_);
	unsigned char* selected = nullptr;

	if (OPENSSL_NPN_NEGOTIATED != SSL_select_next_proto(&selected, out_len, own.data(),
	                                                    static_cast<unsigned int>(own.size()), in,
	                                                    in_len))
	{
		return SSL_TLSEXT_ERR_ALERT_FATAL;
	}
	*out = selected;
	return SSL_TLSEXT_ERR_OK;
}

int TlsSession::verify_callback(X509_STORE_CTX* store, void* /*unused*/) noexcept
{
	const auto* const ssl = static_cast<const SSL*>(
	    X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx()));
	auto* const session = static_cast<TlsSession*>(SSL_get_app_data(ssl));

	if (!session->accept_peer(store))
	{
		// Every refusal sends the same alert, so a server can't tell which keys the client knows.
		X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
		return 0;
	}
	return 1;
}

/** @brief Checks the peer's certificate. Sets state_ when the host key is refused. */
bool TlsSession::accept_peer(const X509_STORE_CTX* store) noexcept
{
	const auto key = tls_cert_key(X509_STORE_CTX_get0_cert(store));

	// A peer that ignores the ALPN extension gets this far, so it is checked here.
	version_ = agreed_version(ssl_.get(), newest_);
	key_exchange_ = agreed_key_exchange(ssl_.get());
	if (!key || 1 != sk_X509_num(X509_STORE_CTX_get0_untrusted(store)) || !version_ ||
	    !key_exchange_)
	{
		return false;
	}
	offered_key_ = key;
	if (0 == SSL_is_server(ssl_.get()) && expected_key_ != key)
	{
		state_ = expected_key_ ? TlsState::host_key_changed : TlsState::unknown_host_key;
		return false;
	}
	return true;
}

/** @brief Err::ok when the session is open, Err::invalid before that, Err::closed after it. */
Err TlsSession::check_open() const noexcept
{
	if (TlsState::open == state_)
	{
		return Err::ok;
	}
	return (TlsState::handshake == state_) ? Err::invalid : Err::closed;
}

/** @brief Ends the session after an OpenSSL error. @return err. */
Err TlsSession::fail(Err err) noexcept
{
	const char* const reason = ERR_reason_error_string(ERR_peek_error());

	error_text_ = (nullptr == reason) ? "unknown TLS error" : reason;
	ERR_clear_error();
	if (Err::closed != check_open())
	{
		state_ = TlsState::failed;
	}
	return err;
}

Err TlsSession::feed(crypto::ByteView bytes) noexcept
{
	std::size_t stored = 0;

	if (Err::closed == check_open())
	{
		return Err::closed;
	}
	clear_errors();
	if (!bytes.empty() &&
	    (1 != BIO_write_ex(SSL_get_rbio(ssl_.get()), bytes.data(), bytes.size(), &stored) ||
	     bytes.size() != stored))
	{
		return fail(Err::no_memory);
	}
	return Err::ok;
}

void TlsSession::take_output(std::vector<std::uint8_t>& out)
{
	const std::size_t before = out.size();
	const std::size_t pending = output_size();
	std::size_t got = 0;

	if (0 != pending)
	{
		out.resize(before + pending);
		BIO_read_ex(SSL_get_wbio(ssl_.get()), out.data() + before, pending, &got);
		out.resize(before + got);
	}
}

std::size_t TlsSession::output_size() const noexcept
{
	return BIO_ctrl_pending(SSL_get_wbio(ssl_.get()));
}

Err TlsSession::handshake() noexcept
{
	if (TlsState::handshake != state_)
	{
		return check_open();
	}
	clear_errors();

	const int result = SSL_do_handshake(ssl_.get());

	if (1 != result && SSL_ERROR_WANT_READ == SSL_get_error(ssl_.get(), result))
	{
		return Err::again;
	}
	// Without a checked certificate there is no login, whatever OpenSSL says.
	if (1 != result || !offered_key_)
	{
		return fail((TlsState::handshake == state_) ? Err::protocol : Err::crypto);
	}
	peer_key_ = offered_key_;
	state_ = TlsState::open;
	return Err::ok;
}

Err TlsSession::read(std::span<std::uint8_t> out, std::size_t& got) noexcept
{
	const Err usable = check_open();

	got = 0;
	if (Err::ok != usable)
	{
		return usable;
	}
	if (out.empty())
	{
		return Err::invalid;
	}
	clear_errors();

	const int result = SSL_read_ex(ssl_.get(), out.data(), out.size(), &got);

	if (1 == result)
	{
		return Err::ok;
	}
	switch (SSL_get_error(ssl_.get(), result))
	{
	case SSL_ERROR_WANT_READ:
		return Err::again;
	case SSL_ERROR_ZERO_RETURN:
		shutdown();
		return Err::closed;
	default:
		return fail(Err::protocol);
	}
}

Err TlsSession::write(crypto::ByteView plain) noexcept
{
	const Err usable = check_open();
	std::size_t written = 0;

	if (Err::ok != usable || plain.empty())
	{
		return usable;
	}
	clear_errors();
	// The output never fills up, so the only "try again" comes from a peer that splits a key update
	// over two records. Ours never does, so that is an error too.
	if (1 != SSL_write_ex(ssl_.get(), plain.data(), plain.size(), &written))
	{
		return fail(Err::protocol);
	}
	return Err::ok;
}

Err TlsSession::update_keys() noexcept
{
	const Err usable = check_open();

	if (Err::ok != usable)
	{
		return usable;
	}
	clear_errors();
	// SSL_key_update only schedules the message. SSL_do_handshake puts it into the output.
	if (1 != SSL_key_update(ssl_.get(), SSL_KEY_UPDATE_REQUESTED) ||
	    1 != SSL_do_handshake(ssl_.get()))
	{
		return fail(Err::protocol);
	}
	return Err::ok;
}

void TlsSession::shutdown() noexcept
{
	if (TlsState::open == state_)
	{
		SSL_shutdown(ssl_.get());
		clear_errors();
	}
	if (Err::closed != check_open())
	{
		state_ = TlsState::closed;
	}
}

Err TlsSession::take_udp_secret(crypto::SecretKey& secret) noexcept
{
	secret.clear();
	if (TlsState::open != state_ || udp_secret_taken_)
	{
		return Err::invalid;
	}
	clear_errors();
	if (1 != SSL_export_keying_material(ssl_.get(), secret.data(), crypto::SecretKey::size(),
	                                    proto::LABEL_EXPORTER.data(), proto::LABEL_EXPORTER.size(),
	                                    nullptr, 0, 0))
	{
		secret.clear();
		return fail(Err::crypto);
	}
	udp_secret_taken_ = true;
	return Err::ok;
}

TlsState TlsSession::state() const noexcept
{
	return state_;
}

const std::optional<crypto::PublicKey>& TlsSession::peer_key() const noexcept
{
	return peer_key_;
}

std::optional<proto::Version> TlsSession::version() const noexcept
{
	return peer_key_ ? version_ : std::nullopt;
}

std::optional<KeyExchange> TlsSession::key_exchange() const noexcept
{
	return peer_key_ ? key_exchange_ : std::nullopt;
}

std::optional<crypto::PublicKey> TlsSession::offered_host_key() const noexcept
{
	const bool refused =
	    TlsState::unknown_host_key == state_ || TlsState::host_key_changed == state_;

	return refused ? offered_key_ : std::nullopt;
}

const char* TlsSession::error_text() const noexcept
{
	return error_text_;
}

} // namespace vpn
