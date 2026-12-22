/**
 * @file tls_session.hpp
 * @brief The TLS 1.3 login and stream of SRD/docs/02-protocol.md §4, without any I/O.
 *
 * The caller moves the bytes. After feed(), call handshake() until it returns Err::ok, then read()
 * until it returns Err::again. After **every** call, also one that failed, send what take_output()
 * gives: it can hold a handshake message, a key update or an alert.
 */
#ifndef VPN_TLS_SESSION_HPP
#define VPN_TLS_SESSION_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/key_exchange.hpp"
#include "vpn/openssl_ptr.hpp"
#include "vpn/protocol.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace vpn
{

enum class TlsRole
{
	client,
	server
};

/** Everything after open is final: the session can't be used any more. */
enum class TlsState
{
	handshake,
	open,
	closed,           /**< shutdown() was called, or the peer closed the stream cleanly. */
	unknown_host_key, /**< Client: no host key was expected. See offered_host_key(). */
	host_key_changed, /**< Client: another host key was expected. See offered_host_key(). */
	failed            /**< Any other TLS error. See error_text(). */
};

/** What a side agrees to. */
struct TlsOptions
{
	PostQuantum post_quantum = PostQuantum::optional;
	/** The newest protocol version to agree on. Only tests change it, to play an old program. */
	proto::Version newest = proto::Version::v3;
	/** Whether to use OpenSSL's ML-KEM. Only tests change it, to play an OpenSSL without it. */
	bool ml_kem = ml_kem_available();
};

/** The TLS settings and the own certificate. All sessions of one role share it, in any thread. */
class TlsContext
{
	struct Token
	{
		explicit Token() = default;
	};

public:
	TlsContext(Token token, TlsRole role, proto::Version newest, ossl::SslCtxPtr ctx) noexcept;

	/**
	 * @brief Creates a context.
	 * @param role Own side of the connection.
	 * @param seed Ed25519 seed of the own host or client key. Only OpenSSL keeps a copy.
	 * @param options What to agree to.
	 * @return The context, or nullptr when OpenSSL fails, or when post-quantum key exchange is
	 *         required and OpenSSL has none.
	 */
	static std::unique_ptr<TlsContext> create(TlsRole role, const crypto::SecretKey& seed,
	                                          const TlsOptions& options = {});

private:
	friend class TlsSession;

	TlsRole role_;
	proto::Version newest_;
	ossl::SslCtxPtr ctx_;
};

/** One TLS connection. Not thread-safe. It may outlive its context. */
class TlsSession
{
	struct Token
	{
		explicit Token() = default;
	};

public:
	/** Largest plaintext of one TLS record (RFC 8446 §5.1). Bigger writes make several records. */
	static constexpr std::size_t MAX_RECORD = 16384;

	TlsSession(Token token, ossl::SslPtr ssl, proto::Version newest,
	           const std::optional<crypto::PublicKey>& host_key) noexcept;
	~TlsSession() = default;

	// OpenSSL holds a pointer to the session.
	TlsSession(const TlsSession&) = delete;
	TlsSession& operator=(const TlsSession&) = delete;
	TlsSession(TlsSession&&) = delete;
	TlsSession& operator=(TlsSession&&) = delete;

	/**
	 * @brief Creates a session in the state TlsState::handshake.
	 * @param context Own role, settings and certificate.
	 * @param host_key Client: the only server key to accept. With nullopt, or when the server has
	 *        another key, the handshake fails before the client's certificate is sent. Servers
	 *        ignore it.
	 * @return The session, or nullptr when OpenSSL fails.
	 */
	static std::unique_ptr<TlsSession>
	create(const TlsContext& context, const std::optional<crypto::PublicKey>& host_key = {});

	/**
	 * @brief Stores bytes received from the peer. Call handshake() or read() next.
	 * @param bytes Any part of the stream.
	 * @return Err::ok, Err::closed when the session has ended, or Err::no_memory, which ends it.
	 */
	Err feed(crypto::ByteView bytes) noexcept;

	/**
	 * @brief Moves all bytes that must go to the peer out of the session, in every state. Never
	 *        drop or reorder them: one missing record breaks the connection.
	 * @param out The bytes are appended to it.
	 */
	void take_output(std::vector<std::uint8_t>& out);

	/** @brief Size of the waiting output. @return Number of bytes take_output() would give. */
	[[nodiscard]] std::size_t output_size() const noexcept;

	/**
	 * @brief Continues the handshake with the bytes received so far. The client calls it once
	 *        before it has received anything, to make the first message.
	 *
	 * The client finishes before the server has checked its certificate. If the server refuses it,
	 * the client's read() fails.
	 *
	 * @return Err::ok when the session is open, Err::again when more bytes are needed, Err::closed
	 *         when the session had already ended, Err::crypto when the host key was refused, or
	 *         Err::protocol for any other failure.
	 */
	Err handshake() noexcept;

	/**
	 * @brief Reads decrypted bytes.
	 * @param out Buffer, at least 1 byte.
	 * @param got Receives the number of bytes read, 0 on failure.
	 * @return Err::ok, Err::again when more bytes are needed, Err::invalid for an empty buffer or
	 *         before the handshake is done, Err::closed when the session has ended or the peer
	 *         closes it, or Err::protocol, which ends the session.
	 */
	Err read(std::span<std::uint8_t> out, std::size_t& got) noexcept;

	/**
	 * @brief Encrypts all of the bytes into the output, or none of them. There is no partial write
	 *        and no "try again", and the output has no limit. So decide **before** this call
	 *        whether to drop a packet (TCP_HIGH_WATER). Afterwards nothing may be dropped.
	 * @param plain Bytes to send. Every call makes its own TLS record, so join small frames.
	 * @return Err::ok, Err::invalid before the handshake is done, Err::closed when the session has
	 *         ended, or Err::protocol, which ends the session.
	 */
	Err write(crypto::ByteView plain) noexcept;

	/**
	 * @brief Renews the TLS keys of both directions. The peer renews its own before it next writes.
	 * @return The same as write().
	 */
	Err update_keys() noexcept;

	/**
	 * @brief Ends the session. If it was open, the output gets a message that tells the peer. When
	 *        the peer closes first, read() does this by itself.
	 */
	void shutdown() noexcept;

	/**
	 * @brief Gives the secret for the first UDP keys, once. Deriving those keys a second time would
	 *        repeat nonces (SRD/docs/02-protocol.md §4.5).
	 * @param secret Receives the secret, or zeros on failure.
	 * @return Err::ok, Err::invalid when the session isn't open or the secret was already taken, or
	 *         Err::crypto, which ends the session.
	 */
	Err take_udp_secret(crypto::SecretKey& secret) noexcept;

	/** @brief Progress of the session. @return The state, which also tells why a session ended. */
	[[nodiscard]] TlsState state() const noexcept;

	/**
	 * @brief The peer's key, proven by the handshake.
	 * @return The key, or nullopt if the handshake never finished.
	 */
	[[nodiscard]] const std::optional<crypto::PublicKey>& peer_key() const noexcept;

	/**
	 * @brief The protocol version that ALPN picked, protected by the handshake.
	 * @return The version, or nullopt if the handshake never finished.
	 */
	[[nodiscard]] std::optional<proto::Version> version() const noexcept;

	/**
	 * @brief How the session's secret was agreed, protected by the handshake.
	 * @return The key exchange, or nullopt if the handshake never finished.
	 */
	[[nodiscard]] std::optional<KeyExchange> key_exchange() const noexcept;

	/**
	 * @brief The host key that was refused. The server has **not** proven that it owns this key.
	 * @return The key in the states unknown_host_key and host_key_changed, otherwise nullopt.
	 */
	[[nodiscard]] std::optional<crypto::PublicKey> offered_host_key() const noexcept;

	/** @brief OpenSSL's reason for the last failure. @return Text for logs, never nullptr. */
	[[nodiscard]] const char* error_text() const noexcept;

private:
	friend class TlsContext;

	static int select_alpn(SSL* ssl, const unsigned char** out, unsigned char* out_len,
	                       const unsigned char* in, unsigned int in_len, void* unused) noexcept;
	static int verify_callback(X509_STORE_CTX* store, void* unused) noexcept;
	bool accept_peer(const X509_STORE_CTX* store) noexcept;
	[[nodiscard]] Err check_open() const noexcept;
	Err fail(Err err) noexcept;

	TlsState state_ = TlsState::handshake;
	bool udp_secret_taken_ = false;
	proto::Version newest_;
	std::optional<proto::Version> version_; /**< Set before the peer is accepted. */
	std::optional<KeyExchange> key_exchange_; /**< Likewise. */
	std::optional<crypto::PublicKey> expected_key_;
	std::optional<crypto::PublicKey> offered_key_; /**< In the certificate, not yet proven. */
	std::optional<crypto::PublicKey> peer_key_;
	const char* error_text_ = "no error";
	ossl::SslPtr ssl_;
};

} // namespace vpn

#endif // VPN_TLS_SESSION_HPP
