#include "test_main.hpp"
#include "vpn/protocol.hpp"
#include "vpn/tls_cert.hpp"
#include "vpn/tls_session.hpp"

#include <algorithm>
#include <array>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

using namespace vpn;

namespace
{

using Bytes = std::vector<std::uint8_t>;

constexpr std::uint8_t CLIENT_SEED = 1;
constexpr std::uint8_t SERVER_SEED = 2;

crypto::SecretKey seed_of(std::uint8_t value)
{
	crypto::SecretKey seed;

	std::ranges::fill(seed.span(), value);
	return seed;
}

crypto::PublicKey public_of(std::uint8_t value)
{
	crypto::PublicKey pub{};

	ASSERT_EQ(Err::ok, crypto::ed25519_public(seed_of(value), pub));
	return pub;
}

std::unique_ptr<TlsSession> make_session(TlsRole role, std::uint8_t seed,
                                         const std::optional<crypto::PublicKey>& host_key = {},
                                         const TlsOptions& options = {})
{
	const auto context = TlsContext::create(role, seed_of(seed), options);

	ASSERT_TRUE(nullptr != context);
	auto session = TlsSession::create(*context, host_key);
	ASSERT_TRUE(nullptr != session);
	return session; // it outlives its context
}

std::unique_ptr<TlsSession> make_client()
{
	return make_session(TlsRole::client, CLIENT_SEED, public_of(SERVER_SEED));
}

std::unique_ptr<TlsSession> make_server()
{
	return make_session(TlsRole::server, SERVER_SEED);
}

struct RawOptions
{
	const char* key_type = "ED25519"; // nullptr: no certificate
	std::string_view alpn = proto::alpn(proto::Version::v2);
	int max_version = TLS1_3_VERSION;
	bool expired = false;
	bool extra_cert = false;
	const char* groups = nullptr; // nullptr: OpenSSL's own
};

/** A peer that is plain OpenSSL, accepts every certificate and can break the rules. */
class RawPeer
{
public:
	RawPeer(TlsRole role, const RawOptions& options)
	    : ctx_(SSL_CTX_new(TLS_method())), alpn_{ static_cast<std::uint8_t>(options.alpn.size()) }
	{
		alpn_.insert(alpn_.end(), options.alpn.begin(), options.alpn.end());
		SSL_CTX_set_max_proto_version(ctx_.get(), options.max_version);
		SSL_CTX_set_verify(ctx_.get(), SSL_VERIFY_PEER, nullptr);
		SSL_CTX_set_cert_verify_callback(
		    ctx_.get(), [](X509_STORE_CTX*, void*) { return 1; }, nullptr);
		SSL_CTX_set_alpn_select_cb(ctx_.get(), select_alpn, this);
		if (!options.alpn.empty())
		{
			ASSERT_EQ(0, SSL_CTX_set_alpn_protos(ctx_.get(), alpn_.data(),
			                                     static_cast<unsigned int>(alpn_.size())));
		}
		if (nullptr != options.groups)
		{
			ASSERT_EQ(1, SSL_CTX_set1_groups_list(ctx_.get(), options.groups));
		}
		if (nullptr != options.key_type)
		{
			use_cert(options);
		}
		ssl_.reset(SSL_new(ctx_.get()));
		ASSERT_TRUE(nullptr != ssl_);
		SSL_set_bio(ssl_.get(), BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
		SSL_set_msg_callback(ssl_.get(), on_message);
		SSL_set_msg_callback_arg(ssl_.get(), this);
		if (TlsRole::client == role)
		{
			SSL_set_connect_state(ssl_.get());
		}
		else
		{
			SSL_set_accept_state(ssl_.get());
		}
	}

	~RawPeer() = default;
	RawPeer(const RawPeer&) = delete;
	RawPeer& operator=(const RawPeer&) = delete;
	RawPeer(RawPeer&&) = delete;
	RawPeer& operator=(RawPeer&&) = delete;

	SSL* ssl() const
	{
		return ssl_.get();
	}

	/** @brief How many handshake messages of one type this peer received or sent. */
	std::ptrdiff_t received(int type) const
	{
		return std::ranges::count(received_, type);
	}

	std::ptrdiff_t sent(int type) const
	{
		return std::ranges::count(sent_, type);
	}

private:
	void use_cert(const RawOptions& options)
	{
		const std::string_view type = options.key_type;
		const EVP_MD* const digest = ("ED25519" == type) ? nullptr : EVP_sha256();
		const ossl::PkeyPtr key(
		    ("RSA" == type)  ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", std::size_t{ 2048 })
		    : ("EC" == type) ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")
		                     : EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
		const ossl::X509Ptr cert(X509_new());

		ASSERT_TRUE(nullptr != key && nullptr != cert);
		X509_gmtime_adj(X509_getm_notBefore(cert.get()), -1000);
		X509_gmtime_adj(X509_getm_notAfter(cert.get()), options.expired ? -500 : 1000);
		X509_set_pubkey(cert.get(), key.get());
		ASSERT_TRUE(0 < X509_sign(cert.get(), key.get(), digest));
		ASSERT_EQ(1, SSL_CTX_use_certificate(ctx_.get(), cert.get()));
		ASSERT_EQ(1, SSL_CTX_use_PrivateKey(ctx_.get(), key.get()));
		if (options.extra_cert)
		{
			ASSERT_EQ(1, SSL_CTX_add1_chain_cert(ctx_.get(), cert.get()));
		}
	}

	static int select_alpn(SSL* /*ssl*/, const unsigned char** out, unsigned char* out_len,
	                       const unsigned char* /*in*/, unsigned int /*in_len*/, void* arg)
	{
		const auto* const self = static_cast<RawPeer*>(arg);

		*out = self->alpn_.data() + 1;
		*out_len = static_cast<unsigned char>(self->alpn_.size() - 1);
		return (0 == *out_len) ? SSL_TLSEXT_ERR_NOACK : SSL_TLSEXT_ERR_OK;
	}

	static void on_message(int write, int /*version*/, int content_type, const void* data,
	                       std::size_t len, SSL* /*ssl*/, void* arg)
	{
		auto* const self = static_cast<RawPeer*>(arg);

		if (SSL3_RT_HANDSHAKE == content_type && 0 < len)
		{
			(0 == write ? self->received_ : self->sent_)
			    .push_back(*static_cast<const std::uint8_t*>(data));
		}
	}

	ossl::SslCtxPtr ctx_;
	Bytes alpn_; // a TLS list: a length byte, then the name
	std::vector<int> received_;
	std::vector<int> sent_;
	ossl::SslPtr ssl_;
};

Bytes take(TlsSession& session)
{
	Bytes out;

	session.take_output(out);
	EXPECT_EQ(0, session.output_size());
	return out;
}

Bytes take(const RawPeer& peer)
{
	BIO* const bio = SSL_get_wbio(peer.ssl());
	Bytes out(BIO_ctrl_pending(bio));

	if (!out.empty())
	{
		ASSERT_EQ(out.size(), BIO_read(bio, out.data(), static_cast<int>(out.size())));
	}
	return out;
}

/** @brief Gives bytes to a session, in small parts if wanted, and continues its handshake. */
void give(TlsSession& session, const Bytes& bytes, std::size_t part = SIZE_MAX)
{
	for (std::size_t i = 0; bytes.size() > i; i += std::min(part, bytes.size()))
	{
		const auto rest = std::span(bytes).subspan(i);

		// A session that has ended refuses the rest, which the tests check through its state.
		(void)session.feed(rest.first(std::min(part, rest.size())));
		(void)session.handshake();
	}
}

void give(const RawPeer& peer, const Bytes& bytes, std::size_t /*part*/ = SIZE_MAX)
{
	std::uint8_t unused = 0;

	if (!bytes.empty())
	{
		const int size = static_cast<int>(bytes.size());

		ASSERT_EQ(size, BIO_write(SSL_get_rbio(peer.ssl()), bytes.data(), size));
	}
	SSL_do_handshake(peer.ssl());
	SSL_peek(peer.ssl(), &unused, 1); // handles what follows the handshake, such as key updates
}

/** @brief Moves bytes between two peers until both are silent. */
template <class Client, class Server>
void connect(Client& client, Server& server, std::size_t part = SIZE_MAX)
{
	if constexpr (std::is_same_v<Client, TlsSession>)
	{
		(void)client.handshake();
	}
	else
	{
		give(client, {});
	}
	for (bool busy = true; busy;)
	{
		const Bytes to_server = take(client);
		give(server, to_server, part);

		const Bytes to_client = take(server);
		give(client, to_client, part);
		busy = !to_server.empty() || !to_client.empty();
	}
}

/** @brief Reads everything there is. */
Bytes read_all(TlsSession& session)
{
	Bytes out;
	std::array<std::uint8_t, 1000> part{};
	std::size_t got = 0;
	Err err = session.read(part, got);

	for (; Err::ok == err; err = session.read(part, got))
	{
		out.insert(out.end(), part.begin(), part.begin() + static_cast<std::ptrdiff_t>(got));
	}
	EXPECT_EQ(Err::again, err);
	EXPECT_EQ(0, got);
	return out;
}

/** @brief Moves the output of one open session to the other and returns what arrived. */
Bytes deliver(TlsSession& from, TlsSession& to, std::size_t part = SIZE_MAX)
{
	const Bytes wire = take(from);
	Bytes plain;

	for (std::size_t i = 0; wire.size() > i; i += std::min(part, wire.size()))
	{
		const auto rest = std::span(wire).subspan(i);

		ASSERT_EQ(Err::ok, to.feed(rest.first(std::min(part, rest.size()))));
		const Bytes got = read_all(to);
		plain.insert(plain.end(), got.begin(), got.end());
	}
	return plain;
}

void assert_unusable(TlsSession& session)
{
	const crypto::SecretKey zeros;
	crypto::SecretKey secret = seed_of(9);
	Bytes buffer(10);
	std::size_t got = 1;

	take(session);
	ASSERT_EQ(Err::closed, session.feed(buffer));
	ASSERT_EQ(Err::closed, session.handshake());
	ASSERT_EQ(Err::closed, session.read(buffer, got));
	ASSERT_EQ(0, got);
	ASSERT_EQ(Err::closed, session.write(buffer));
	ASSERT_EQ(Err::closed, session.update_keys());
	ASSERT_EQ(Err::invalid, session.take_udp_secret(secret));
	ASSERT_BYTES_EQ(zeros.span(), secret.span());
	const TlsState before = session.state();
	session.shutdown();
	ASSERT_EQ(before, session.state());
	ASSERT_EQ(0, session.output_size());
}

/** @brief A client and a server after a successful login. */
struct Pair
{
	std::unique_ptr<TlsSession> client = make_client();
	std::unique_ptr<TlsSession> server = make_server();

	Pair()
	{
		connect(*client, *server);
		ASSERT_EQ(TlsState::open, client->state());
		ASSERT_EQ(TlsState::open, server->state());
	}
};

/** @brief Our client and our server must both refuse this peer. */
void assert_refused_by_both(const RawOptions& options)
{
	// The client expects no host key, so any accepted certificate would end in unknown_host_key.
	const auto client = make_session(TlsRole::client, CLIENT_SEED);
	const auto server = make_server();
	const RawPeer raw_server(TlsRole::server, options);
	const RawPeer raw_client(TlsRole::client, options);

	connect(*client, raw_server);
	ASSERT_EQ(TlsState::failed, client->state());
	ASSERT_TRUE(!client->offered_host_key() && !client->peer_key());
	ASSERT_EQ(0, raw_server.received(SSL3_MT_CERTIFICATE));
	assert_unusable(*client);

	connect(raw_client, *server);
	ASSERT_EQ(TlsState::failed, server->state());
	ASSERT_TRUE(!server->peer_key());
	assert_unusable(*server);
}

} // namespace

TEST(cert_holds_the_key_and_is_deterministic)
{
	const auto a = make_tls_cert(seed_of(7));
	const auto b = make_tls_cert(seed_of(7));

	ASSERT_TRUE(a && b);
	ASSERT_TRUE(public_of(7) == tls_cert_key(a->cert.get()));
	ASSERT_EQ(1, X509_verify(a->cert.get(), a->key.get()));
	ASSERT_EQ(0, X509_cmp(a->cert.get(), b->cert.get()));
	ASSERT_TRUE(!tls_cert_key(nullptr));
}

TEST(login_shows_both_keys_and_one_secret)
{
	const crypto::SecretKey zeros;
	crypto::SecretKey client_secret;
	crypto::SecretKey server_secret;
	const Pair pair;

	ASSERT_TRUE(public_of(SERVER_SEED) == pair.client->peer_key());
	ASSERT_TRUE(public_of(CLIENT_SEED) == pair.server->peer_key());
	ASSERT_TRUE(!pair.client->offered_host_key());
	ASSERT_EQ(Err::ok, pair.client->take_udp_secret(client_secret));
	ASSERT_EQ(Err::ok, pair.server->take_udp_secret(server_secret));
	ASSERT_BYTES_EQ(client_secret.span(), server_secret.span());
	ASSERT_TRUE(!test::bytes_equal(zeros.span(), client_secret.span()));

	// A second derivation would repeat nonces.
	ASSERT_EQ(Err::invalid, pair.client->take_udp_secret(client_secret));
	ASSERT_BYTES_EQ(zeros.span(), client_secret.span());
}

TEST(nothing_works_before_the_handshake)
{
	const auto client = make_client();
	crypto::SecretKey secret;
	Bytes buffer(10);
	std::size_t got = 0;

	ASSERT_EQ(Err::again, client->handshake());
	ASSERT_EQ(Err::invalid, client->read(buffer, got));
	ASSERT_EQ(Err::invalid, client->write(buffer));
	ASSERT_EQ(Err::invalid, client->update_keys());
	ASSERT_EQ(Err::invalid, client->take_udp_secret(secret));
	ASSERT_EQ(TlsState::handshake, client->state());
}

TEST(data_in_both_directions)
{
	const Pair pair;
	const Bytes big(100000, 5); // several records
	const Bytes small{ 1, 2, 3 };

	ASSERT_EQ(Err::ok, pair.client->write(big));
	ASSERT_EQ(Err::ok, pair.client->write({}));
	ASSERT_EQ(Err::ok, pair.server->write(small));
	ASSERT_EQ(Err::ok, pair.server->write(small));
	ASSERT_BYTES_EQ(big, deliver(*pair.client, *pair.server));
	ASSERT_BYTES_EQ((Bytes{ 1, 2, 3, 1, 2, 3 }), deliver(*pair.server, *pair.client));
}

TEST(everything_one_byte_at_a_time)
{
	const auto client = make_client();
	const auto server = make_server();
	const Bytes text(300, 8);

	connect(*client, *server, 1);
	ASSERT_EQ(TlsState::open, client->state());
	ASSERT_EQ(TlsState::open, server->state());
	ASSERT_EQ(Err::ok, client->write(text));
	ASSERT_EQ(Err::ok, server->write(text));
	ASSERT_BYTES_EQ(text, deliver(*client, *server, 1));
	ASSERT_BYTES_EQ(text, deliver(*server, *client, 1));
}

TEST(key_update_under_traffic)
{
	const Pair pair;
	const Bytes text(50, 3);

	for (int round = 0; 5 > round; ++round)
	{
		ASSERT_EQ(Err::ok, pair.client->write(text));
		ASSERT_EQ(Err::ok, pair.server->write(text));
		ASSERT_EQ(Err::ok, pair.client->update_keys());
		ASSERT_EQ(Err::ok, pair.client->write(text));

		// The server also writes while only a part of the key update has arrived.
		const Bytes wire = take(*pair.client);
		std::size_t got_by_server = 0;
		for (const std::uint8_t byte : wire)
		{
			ASSERT_EQ(Err::ok, pair.server->feed({ &byte, 1 }));
			ASSERT_EQ(Err::ok, pair.server->write({ &byte, 1 }));
			got_by_server += read_all(*pair.server).size();
		}
		ASSERT_EQ(2 * text.size(), got_by_server);
		ASSERT_EQ(text.size() + wire.size(), deliver(*pair.server, *pair.client, 7).size());
	}
	ASSERT_EQ(Err::ok, pair.server->update_keys());
	ASSERT_EQ(Err::ok, pair.client->update_keys()); // both at once
	ASSERT_EQ(Err::ok, pair.server->write(text));
	ASSERT_BYTES_EQ(text, deliver(*pair.server, *pair.client));
	ASSERT_BYTES_EQ(Bytes{}, deliver(*pair.client, *pair.server));
	ASSERT_EQ(Err::ok, pair.client->write(text));
	ASSERT_BYTES_EQ(text, deliver(*pair.client, *pair.server));
}

TEST(key_update_renews_both_directions)
{
	const RawPeer client(TlsRole::client, {});
	const auto server = make_server();

	connect(client, *server);
	ASSERT_EQ(TlsState::open, server->state());
	ASSERT_EQ(Err::ok, server->update_keys());
	give(client, take(*server));
	ASSERT_EQ(1, client.received(SSL3_MT_KEY_UPDATE));
	ASSERT_EQ(1, SSL_write(client.ssl(), "x", 1)); // the answer goes out before the next data
	ASSERT_EQ(1, client.sent(SSL3_MT_KEY_UPDATE));
}

TEST(unknown_host_key_hides_the_client)
{
	const auto client = make_session(TlsRole::client, CLIENT_SEED);
	const auto server = make_server();

	ASSERT_EQ(Err::again, client->handshake());
	ASSERT_EQ(Err::ok, server->feed(take(*client)));
	ASSERT_EQ(Err::again, server->handshake());
	ASSERT_EQ(Err::ok, client->feed(take(*server)));
	ASSERT_EQ(Err::crypto, client->handshake());
	ASSERT_EQ(TlsState::unknown_host_key, client->state());
	ASSERT_TRUE(public_of(SERVER_SEED) == client->offered_host_key());
	ASSERT_TRUE(!client->peer_key());

	// The alert still has to go out.
	ASSERT_EQ(Err::ok, server->feed(take(*client)));
	ASSERT_EQ(Err::protocol, server->handshake());
	ASSERT_EQ(TlsState::failed, server->state());
	ASSERT_TRUE(!server->peer_key());
	ASSERT_TRUE(std::string_view("no error") != server->error_text());
	assert_unusable(*client);
	assert_unusable(*server);
}

TEST(changed_host_key_hides_the_client)
{
	const auto client = make_session(TlsRole::client, CLIENT_SEED, public_of(3));
	const auto server = make_server();

	connect(*client, *server);
	ASSERT_EQ(TlsState::host_key_changed, client->state());
	ASSERT_TRUE(public_of(SERVER_SEED) == client->offered_host_key());
	ASSERT_EQ(TlsState::failed, server->state());
	ASSERT_TRUE(!server->peer_key());
	assert_unusable(*client);
}

TEST(refused_server_never_receives_a_client_certificate)
{
	const RawPeer first(TlsRole::server, {});
	const RawPeer second(TlsRole::server, {});
	const auto without_key = make_session(TlsRole::client, CLIENT_SEED);
	const auto other_key = make_session(TlsRole::client, CLIENT_SEED, public_of(3));

	connect(*without_key, first);
	connect(*other_key, second);
	ASSERT_EQ(TlsState::unknown_host_key, without_key->state());
	ASSERT_EQ(TlsState::host_key_changed, other_key->state());
	for (const RawPeer* const server : { &first, &second })
	{
		ASSERT_EQ(1, server->sent(SSL3_MT_CERTIFICATE_REQUEST));
		ASSERT_EQ(1, server->received(SSL3_MT_CLIENT_HELLO));
		ASSERT_EQ(0, server->received(SSL3_MT_CERTIFICATE));
	}
}

TEST(client_without_certificate)
{
	const RawPeer client(TlsRole::client, { .key_type = nullptr });
	const auto server = make_server();

	connect(client, *server);
	ASSERT_EQ(TlsState::failed, server->state());
	ASSERT_TRUE(!server->peer_key());
}

TEST(only_ed25519_certificates)
{
	assert_refused_by_both({ .key_type = "RSA" });
	assert_refused_by_both({ .key_type = "EC" });
}

TEST(only_one_certificate)
{
	assert_refused_by_both({ .extra_cert = true });
}

TEST(expired_certificates_are_accepted)
{
	const RawPeer raw_server(TlsRole::server, { .expired = true });
	const RawPeer raw_client(TlsRole::client, { .expired = true });
	const auto key = tls_cert_key(SSL_get_certificate(raw_server.ssl()));
	const auto client = make_session(TlsRole::client, CLIENT_SEED, key);
	const auto server = make_server();

	ASSERT_TRUE(key.has_value());
	connect(*client, raw_server);
	ASSERT_EQ(TlsState::open, client->state());
	ASSERT_TRUE(key == client->peer_key());
	ASSERT_EQ(1, raw_server.received(SSL3_MT_CERTIFICATE));
	connect(raw_client, *server);
	ASSERT_EQ(TlsState::open, server->state());
}

TEST(the_newest_common_version_is_used)
{
	using enum proto::Version;
	const auto agreed = [](proto::Version client_newest, proto::Version server_newest)
	{
		const auto client =
		    make_session(TlsRole::client, CLIENT_SEED, public_of(SERVER_SEED),
		                 { .newest = client_newest });
		const auto server = make_session(TlsRole::server, SERVER_SEED, {}, { .newest = server_newest });

		ASSERT_TRUE(!client->version() && !server->version());
		connect(*client, *server);
		ASSERT_EQ(TlsState::open, client->state());
		ASSERT_TRUE(client->version().has_value() && client->version() == server->version());
		return *client->version();
	};

	ASSERT_TRUE(v3 == agreed(v3, v3));
	ASSERT_TRUE(v2 == agreed(v3, v2));
	ASSERT_TRUE(v2 == agreed(v2, v3));
	ASSERT_TRUE(v2 == agreed(v2, v2));
}

TEST(a_version_that_was_not_offered_is_refused)
{
	const RawPeer raw_server(TlsRole::server, { .alpn = proto::alpn(proto::Version::v3) });
	const auto client = make_session(TlsRole::client, CLIENT_SEED, {}, { .newest = proto::Version::v2 });

	connect(*client, raw_server);
	ASSERT_EQ(TlsState::failed, client->state());
	ASSERT_TRUE(!client->version());
	ASSERT_EQ(0, raw_server.received(SSL3_MT_CERTIFICATE));
}

/** @return Whether a side can use that key exchange (SRD/docs/02-protocol.md §4.1). */
bool allows(const TlsOptions& side, KeyExchange exchange)
{
	return (KeyExchange::x25519mlkem768 == exchange)
	           ? side.ml_kem && PostQuantum::off != side.post_quantum
	           : PostQuantum::required != side.post_quantum;
}

/** @return Every mode, with ML-KEM (when this OpenSSL has it) and without. */
std::vector<TlsOptions> every_mode()
{
	std::vector<TlsOptions> all;

	for (const PostQuantum mode : { PostQuantum::optional, PostQuantum::required, PostQuantum::off })
	{
		all.push_back({ .post_quantum = mode, .ml_kem = false });
		if (ml_kem_available())
		{
			all.push_back({ .post_quantum = mode, .ml_kem = true });
		}
	}
	return all;
}

TEST(every_pair_of_post_quantum_modes)
{
	using enum KeyExchange;

	for (const TlsOptions& client_side : every_mode())
	{
		for (const TlsOptions& server_side : every_mode())
		{
			if (!client_side.ml_kem && PostQuantum::required == client_side.post_quantum)
			{
				ASSERT_TRUE(nullptr == TlsContext::create(TlsRole::client, seed_of(1), client_side));
				continue;
			}
			if (!server_side.ml_kem && PostQuantum::required == server_side.post_quantum)
			{
				ASSERT_TRUE(nullptr == TlsContext::create(TlsRole::server, seed_of(1), server_side));
				continue;
			}
			const auto client =
			    make_session(TlsRole::client, CLIENT_SEED, public_of(SERVER_SEED), client_side);
			const auto server = make_session(TlsRole::server, SERVER_SEED, {}, server_side);
			const auto both = [&](KeyExchange exchange)
			{ return allows(client_side, exchange) && allows(server_side, exchange); };

			ASSERT_TRUE(!client->key_exchange() && !server->key_exchange());
			connect(*client, *server);
			if (!both(x25519mlkem768) && !both(x25519))
			{
				ASSERT_EQ(TlsState::failed, client->state());
				ASSERT_EQ(TlsState::failed, server->state());
				ASSERT_TRUE(!client->key_exchange() && !server->key_exchange());
				continue;
			}
			ASSERT_EQ(TlsState::open, client->state());
			ASSERT_EQ(TlsState::open, server->state());
			ASSERT_TRUE((both(x25519mlkem768) ? x25519mlkem768 : x25519) == client->key_exchange());
			ASSERT_TRUE(client->key_exchange() == server->key_exchange());
		}
	}
}

TEST(the_server_prefers_ml_kem_whatever_the_client_lists_first)
{
	if (!ml_kem_available())
	{
		SKIP("this OpenSSL has no ML-KEM");
	}
	for (const char* const groups : { "X25519:X25519MLKEM768", "*X25519:*X25519MLKEM768",
	                                  "P-256:X25519:X25519MLKEM768" })
	{
		const RawPeer raw_client(TlsRole::client, { .groups = groups });
		const auto server = make_session(TlsRole::server, SERVER_SEED);

		connect(raw_client, *server);
		ASSERT_EQ(TlsState::open, server->state());
		ASSERT_TRUE(KeyExchange::x25519mlkem768 == server->key_exchange());
	}
}

TEST(either_choice_of_the_server_takes_one_round_trip)
{
	std::vector<const char*> choices{ "X25519" };

	if (ml_kem_available())
	{
		choices.push_back("X25519MLKEM768");
	}
	for (const char* const groups : choices)
	{
		const RawPeer raw_server(TlsRole::server, { .groups = groups });
		const auto client = make_session(TlsRole::client, CLIENT_SEED,
		                                 tls_cert_key(SSL_get_certificate(raw_server.ssl())));

		connect(*client, raw_server);
		ASSERT_EQ(TlsState::open, client->state());
		ASSERT_EQ(1, raw_server.received(SSL3_MT_CLIENT_HELLO)); // 2 after a HelloRetryRequest
	}
}

TEST(other_groups_are_refused)
{
	assert_refused_by_both({ .groups = "P-256" });
}

TEST(alpn_is_required)
{
	assert_refused_by_both({ .alpn = "useless-vpn/1" });
	assert_refused_by_both({ .alpn = "useless-vpn/4" });
	assert_refused_by_both({ .alpn = "" });
}

TEST(tls_1_2_is_refused)
{
	assert_refused_by_both({ .max_version = TLS1_2_VERSION });
}

TEST(no_session_tickets)
{
	const RawPeer client(TlsRole::client, {});
	const auto server = make_server();

	connect(client, *server);
	ASSERT_EQ(TlsState::open, server->state());
	ASSERT_EQ(1, client.received(SSL3_MT_FINISHED));
	ASSERT_EQ(0, client.received(SSL3_MT_NEWSESSION_TICKET));
}

TEST(corrupted_handshake)
{
	const auto client = make_client();
	const auto server = make_server();

	ASSERT_EQ(Err::again, client->handshake());
	give(*server, take(*client));
	Bytes flight = take(*server);
	flight[flight.size() / 2] ^= 1;
	ASSERT_EQ(Err::ok, client->feed(flight));
	ASSERT_EQ(Err::protocol, client->handshake());
	ASSERT_EQ(TlsState::failed, client->state());

	const auto other = make_server();
	ASSERT_EQ(Err::ok, other->feed(Bytes(100, 'x')));
	ASSERT_EQ(Err::protocol, other->handshake());
	assert_unusable(*other);
}

TEST(corrupted_data)
{
	const Pair pair;
	Bytes buffer(100);
	std::size_t got = 0;

	ASSERT_EQ(Err::ok, pair.client->write(buffer));
	Bytes wire = take(*pair.client);
	wire.back() ^= 1;
	ASSERT_EQ(Err::ok, pair.server->feed(wire));
	ASSERT_EQ(Err::protocol, pair.server->read(buffer, got));
	ASSERT_EQ(TlsState::failed, pair.server->state());
	ASSERT_TRUE(public_of(CLIENT_SEED) == pair.server->peer_key()); // still known, for logs

	// The alert ends the client too.
	ASSERT_EQ(Err::ok, pair.client->feed(take(*pair.server)));
	ASSERT_EQ(Err::protocol, pair.client->read(buffer, got));
	assert_unusable(*pair.server);
	assert_unusable(*pair.client);
}

TEST(dropped_record_breaks_the_session)
{
	const Pair pair;
	Bytes buffer(100);
	std::size_t got = 0;

	ASSERT_EQ(Err::ok, pair.client->write(buffer));
	take(*pair.client);
	ASSERT_EQ(Err::ok, pair.client->write(buffer));
	ASSERT_EQ(Err::ok, pair.server->feed(take(*pair.client)));
	ASSERT_EQ(Err::protocol, pair.server->read(buffer, got));
}

TEST(clean_shutdown)
{
	const Pair pair;
	const Bytes text{ 4, 5, 6 };
	Bytes buffer(100);
	std::size_t got = 0;

	ASSERT_EQ(Err::ok, pair.client->write(text));
	pair.client->shutdown();
	ASSERT_EQ(TlsState::closed, pair.client->state());
	ASSERT_EQ(Err::ok, pair.server->feed(take(*pair.client)));
	ASSERT_EQ(Err::ok, pair.server->read(buffer, got));
	ASSERT_BYTES_EQ(text, std::span(buffer).first(got));
	ASSERT_EQ(Err::closed, pair.server->read(buffer, got));
	ASSERT_EQ(TlsState::closed, pair.server->state());
	ASSERT_TRUE(0 != pair.server->output_size()); // its own goodbye
	assert_unusable(*pair.client);
	assert_unusable(*pair.server);
}

TEST(sessions_destroyed_in_the_middle_of_a_handshake)
{
	auto client = make_client();
	auto server = make_server();

	ASSERT_EQ(Err::again, client->handshake());
	give(*server, take(*client));
	client.reset();
	ASSERT_EQ(TlsState::handshake, server->state());
	server->shutdown();
	ASSERT_EQ(TlsState::closed, server->state());
	server.reset();
}
