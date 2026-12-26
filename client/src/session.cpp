#include "vpn/client/session.hpp"

#include "vpn/client/known_hosts.hpp"
#include "vpn/os/wifi.hpp"
#include "vpn/version.hpp"

#include <cstring>
#include <exception>
#include <format>
#include <string>
#include <utility>
#include <variant>

namespace vpn::client
{

namespace
{

/** @return The socket address of an IPv4 address and port. */
sockaddr_in address_of(const TunConfig::Ip4& ip, std::uint16_t port) noexcept
{
	sockaddr_in address{};

	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	std::memcpy(&address.sin_addr, ip.data(), ip.size());
	return address;
}

/** @return "a.b.c.d". */
std::string text_of(const TunConfig::Ip4& ip)
{
	return std::format("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
}

} // namespace

Session::Session(loop::EventLoop& loop, BufferPool& pool, Logger& logger, const NetTimings& timings,
                 ISessionEvents& events)
    : loop_(loop), pool_(pool), logger_(logger), timings_(timings), events_(events), tcp_(loop),
      udp_(loop, pool), outgoing_(loop, pool), phase_timer_(loop, [this] { on_phase_timeout(); }),
      ticker_(loop,
              [this]
              {
	              try
	              {
		              if (nullptr != control_ && Phase::ended != phase_)
		              {
			              control_->tick(now());
		              }
	              }
	              catch (...)
	              {
		              lose("an internal error");
	              }
              })
{
}

Session::~Session()
{
	end(false, ctrl::Code::normal);
}

std::uint64_t Session::now() const noexcept
{
	return uv_now(loop_.get());
}

Err Session::start(const Settings& settings, const crypto::SecretKey& seed,
                   const std::optional<crypto::PublicKey>& host_key)
{
	settings_ = settings;
	known_key_ = host_key;
	tls_context_ =
	    TlsContext::create(TlsRole::client, seed, { .post_quantum = settings.post_quantum });
	if (nullptr != tls_context_)
	{
		tls_ = TlsSession::create(*tls_context_, host_key);
	}
	if (nullptr == tls_)
	{
		end(false, ctrl::Code::normal);
		return Err::crypto;
	}
	sender_ = std::make_unique<Sender>(tcp_, udp_, *tls_, codec_, pool_);
	incoming_ = std::make_unique<IncomingModule>(*tls_, codec_, static_cast<IIncomingSink&>(*this));
	if (Err::ok != tcp_.connect(
	                   address_of(settings_.server_ip, settings_.tcp_port),
	                   [this](Err result) { on_connected(result); },
	                   [this](std::span<const std::uint8_t> bytes) { on_tcp_bytes(bytes); },
	                   [this](const char* reason) { lose(reason); }))
	{
		end(false, ctrl::Code::normal);
		return Err::io;
	}
	phase_timer_.start(timings_.connect_ms);
	logger_.info("connecting to {} port {}", text_of(settings_.server_ip), settings_.tcp_port);
	return Err::ok;
}

void Session::on_phase_timeout() noexcept
{
	switch (phase_)
	{
	case Phase::tcp_connect:
		lose("the TCP connection timed out");
		return;
	case Phase::tls:
		lose("the TLS handshake timed out");
		return;
	case Phase::tun_config_wait:
		try
		{
			lose(std::format("no {} from the server", login_reply()));
		}
		catch (...)
		{
			lose("no answer to the login");
		}
		return;
	case Phase::transport_select:
	case Phase::running:
	case Phase::ended:
		return; // ControlModule keeps these times
	}
}

void Session::on_connected(Err result) noexcept
{
	if (Phase::tcp_connect != phase_)
	{
		return;
	}
	if (Err::ok != result)
	{
		lose("the TCP connection failed");
		return;
	}
	phase_ = Phase::tls;
	phase_timer_.start(timings_.handshake_ms);
	continue_handshake(); // the ClientHello
}

void Session::on_tcp_bytes(std::span<const std::uint8_t> bytes) noexcept
{
	if (Phase::ended == phase_ || Phase::tcp_connect == phase_)
	{
		return;
	}
	if (Err::ok != tls_->feed(bytes))
	{
		lose("TLS: out of memory");
		return;
	}
	if (Phase::tls == phase_)
	{
		continue_handshake();
	}
	if (Phase::tun_config_wait == phase_ || Phase::transport_select == phase_ ||
	    Phase::running == phase_)
	{
		incoming_->read_frames();
	}
	flush_tun(); // with offloads, the data frames of this read in few writes
	flush();
}

void Session::continue_handshake() noexcept
{
	const Err err = tls_->handshake();

	if (Err::ok == err)
	{
		start_login();
		return;
	}
	flush();
	if (Err::again == err || Phase::ended == phase_)
	{
		return;
	}
	switch (tls_->state())
	{
	case TlsState::unknown_host_key:
	{
		const std::optional<crypto::PublicKey> key = tls_->offered_host_key();

		if (!key.has_value())
		{
			lose("the server sent no key");
			return;
		}
		end(false, ctrl::Code::normal);
		events_.fingerprint(settings_.server_ip, *key);
		return;
	}
	case TlsState::host_key_changed:
		fail_changed_key();
		return;
	default:
		try
		{
			lose(std::format("the TLS handshake failed: {}{}", tls_->error_text(),
			                 (PostQuantum::required == settings_.post_quantum)
			                     ? " (post_quantum = required: maybe the server can't do that)"
			                     : ""));
		}
		catch (...)
		{
			lose("the TLS handshake failed");
		}
		return;
	}
}

/** @brief TLS is up. Version 3 sends HELLO together with the end of the handshake. */
void Session::start_login() noexcept
{
	server_.protocol = tls_->version().value_or(proto::Version::v2);
	server_.key_exchange = tls_->key_exchange().value_or(KeyExchange::x25519);
	incoming_->set_version(server_.protocol);
	phase_ = Phase::tun_config_wait;
	phase_timer_.start(timings_.tun_config_ms);
	if (proto::Version::v3 == server_.protocol)
	{
		try
		{
			hello_ = own_hello(software_version());
			if (Err::ok != add_reserved(hello_) || Err::ok != sender_->send_control({ 0, hello_ }))
			{
				lose("HELLO could not be sent");
				return;
			}
		}
		catch (...)
		{
			lose("HELLO could not be sent");
			return;
		}
	}
	flush();
}

/** @return What the server answers a login with, for logs. */
const char* Session::login_reply() const noexcept
{
	return ctrl::to_string((proto::Version::v3 == server_.protocol) ? ctrl::Type::welcome
	                                                                : ctrl::Type::tun_config);
}

void Session::on_control(const ctrl::Message& message, ctrl::Channel /*channel*/)
{
	switch (phase_)
	{
	case Phase::tun_config_wait:
		on_tun_config_wait(message);
		return;
	case Phase::transport_select:
	case Phase::running:
		control_->on_message(message, now());
		return;
	case Phase::tcp_connect:
	case Phase::tls:
	case Phase::ended:
		return;
	}
}

/** @brief Before TUN_CONFIG or WELCOME only AUTH_FAILED is fatal (SRD/docs/02-protocol.md §4.4). */
void Session::on_tun_config_wait(const ctrl::Message& message)
{
	if (const auto* const config = std::get_if<TunConfig>(&message.body)) // only in version 2
	{
		accept_tun_config(*config);
		return;
	}
	if (on_welcome(message))
	{
		return;
	}
	if (const auto* const error = std::get_if<ctrl::Error>(&message.body))
	{
		if (ctrl::Code::auth_failed == error->code)
		{
			fail("AUTH_FAILED: the server doesn't accept this client's key");
			return;
		}
		lose(std::format("the server refused the session: {}", ctrl::to_string(error->code)));
		return;
	}
	if (const auto* const close = std::get_if<ctrl::Close>(&message.body))
	{
		lose(std::format("the server closed the session: {}", ctrl::to_string(close->reason)));
		return;
	}
	on_protocol_error(std::format("{} before {}", ctrl::to_string(ctrl::type_of(message.body)),
	                              login_reply()));
}

/**
 * @brief Handles WELCOME (SRD/docs/02-protocol.md §4.6).
 * @return Whether the message was one.
 */
bool Session::on_welcome(const ctrl::Message& message)
{
	if (const auto* const unsupported = std::get_if<ctrl::Unsupported>(&message.body);
	    nullptr != unsupported && ctrl::Type::welcome == unsupported->type)
	{
		const std::string field = std::format("field {:#06x}", unsupported->field);

		(void)sender_->send_control({ 0, ctrl::Error{ ctrl::Code::unsupported, field } });
		(void)sender_->send_control({ 0, ctrl::Close{ ctrl::Code::unsupported } });
		lose(std::format("the server needs something this client doesn't know: WELCOME {}", field));
		return true;
	}
	const auto* const welcome = std::get_if<Welcome>(&message.body);

	if (nullptr == welcome)
	{
		return false;
	}
	if (0 != message.request_id || !is_answer(*welcome, hello_))
	{
		on_protocol_error("WELCOME doesn't answer HELLO");
		return true;
	}
	server_.software_version = welcome->software_version;
	accept_tun_config(welcome->tunnel);
	return true;
}

void Session::accept_tun_config(const TunConfig& config)
{
	crypto::SecretKey secret;

	// Exactly once per TLS connection (SRD/docs/02-protocol.md §4.5).
	if (Err::ok != tls_->take_udp_secret(secret) || Err::ok != keys_.install_initial(secret))
	{
		lose("the UDP keys could not be made");
		return;
	}
	config_ = config;
	sender_->set_session_id(config.session_id);
	incoming_->set_session_id(config.session_id);
	control_ = std::make_unique<ControlModule>(keys_, static_cast<IControlOutput&>(*this), timings_,
	                                           settings_.rekey_interval_s, now());
	phase_timer_.stop();
	ticker_.start(timings_.tick_ms, timings_.tick_ms);
	logger_.info("{}: {}/{}, mtu {}", login_reply(), text_of(config.tun_ip), config.prefix_len,
	             config.mtu);
	if (settings_.udp_enabled)
	{
		if (Err::ok == open_udp())
		{
			phase_ = Phase::transport_select;
			(void)control_->set_udp(true, now()); // switch_done() ends the phase
			return;
		}
		logger_.warn("no UDP socket: using TCP");
	}
	phase_ = Phase::running;
	events_.established(config_, DataTransport::tcp, server_);
}

/** @brief Opens the UDP socket once. Keys and counters stay when UDP goes off and on. */
Err Session::open_udp()
{
	if (udp_.is_open())
	{
		return Err::ok;
	}
	const Err err = udp_.open(
	    address_of(settings_.server_ip, settings_.udp_port),
	    [this](BufferPtr datagram)
	    {
		    if (!incoming_->on_datagram(*datagram, now()) && !settings_.udp_silent_drop)
		    {
			    logger_.debug("dropped a bad datagram");
		    }
		    flush();
	    },
	    [this] { flush_tun(); }, settings_.udp_offload);

	if (Err::ok == err && settings_.udp_offload)
	{
		logger_.info("the UDP socket {}",
		             udp_.offload() ? "has GSO and GRO" : "has no GSO or GRO: datagrams go one by one");
	}
	if (Err::ok == err)
	{
		space_acks();
	}
	return err;
}

void Session::space_acks() noexcept
{
	try
	{
		const std::string interface = udp_.interface();

		if (AckSpacing::off == settings_.ack_spacing ||
		    (AckSpacing::automatic == settings_.ack_spacing && !os::is_wifi(interface)))
		{
			return;
		}
		sender_->space_acks(loop_, [this] { flush(); });
		logger_.info("TCP acknowledgements over UDP are spaced out (ack_spacing = {}, interface {})",
		             to_string(settings_.ack_spacing), interface.empty() ? "unknown" : interface);
	}
	catch (const std::exception& error)
	{
		logger_.warn("TCP acknowledgements over UDP aren't spaced out: {}", error.what());
	}
}

void Session::on_valid(ctrl::Channel channel)
{
	if (nullptr != control_)
	{
		control_->on_valid(channel, now());
	}
}

void Session::on_packet(std::span<const std::uint8_t> packet)
{
	if (Phase::tun_config_wait == phase_ && proto::Version::v3 == server_.protocol)
	{
		on_protocol_error("a packet before WELCOME");
		return;
	}
	if (Phase::running != phase_ || Err::io != outgoing_.write(packet))
	{
		return; // before START_DATA the packet is dropped
	}
	fail("tun0 write error");
}

void Session::on_protocol_error(std::string_view reason)
{
	if (Phase::ended == phase_)
	{
		return;
	}
	(void)sender_->send_control({ 0, ctrl::Error{ ctrl::Code::protocol_error, {} } });
	(void)sender_->send_control({ 0, ctrl::Close{ ctrl::Code::protocol_error } });
	lose(std::format("protocol error: {}", reason));
}

void Session::on_tls_end(std::string_view reason)
{
	lose(std::format("TLS: {}", reason));
}

Err Session::send_tcp(const ctrl::Message& message)
{
	if (Phase::ended == phase_)
	{
		return Err::closed;
	}
	return sender_->send_control(message);
}

Err Session::send_udp(const ctrl::Message& message)
{
	if (Phase::ended == phase_ || !udp_.is_open())
	{
		return Err::closed;
	}
	const Err err = sender_->send_udp_control(message);

	if (Err::closed == err)
	{
		lose("the UDP send key is used up");
	}
	return err;
}

void Session::use_transport(DataTransport transport, std::string_view reason)
{
	sender_->set_transport(transport);
	logger_.info("data goes over {} ({})", to_string(transport), reason);
	if (Phase::running == phase_) // while connecting, established() says it
	{
		events_.transport_changed(transport, reason);
	}
}

Err Session::update_tls_keys()
{
	if (Err::ok != tls_->update_keys())
	{
		return Err::closed;
	}
	flush();
	return Err::ok;
}

void Session::switch_done(bool udp_wanted, bool applied, std::string_view reason)
{
	if (Phase::transport_select == phase_)
	{
		if (!applied)
		{
			logger_.warn("UDP was refused ({}): using TCP", reason);
		}
		phase_ = Phase::running;
		events_.established(config_, control_->transport(), server_);
		return;
	}
	if (!applied)
	{
		logger_.warn("tunnel.udp_enabled = {} was refused: {}", udp_wanted, reason);
	}
	events_.setting_result(applied, reason);
}

void Session::lost(std::string_view reason)
{
	lose(reason);
}

Err Session::start_data(int tun_fd, bool tun_offload)
{
	if (Phase::running != phase_)
	{
		return Err::invalid;
	}
	return outgoing_.start(
	    tun_fd,
	    [this](BufferPtr packet)
	    {
		    if (Err::closed == sender_->send_packet(std::move(packet)))
		    {
			    lose("the session can't send any more: reconnect");
		    }
	    },
	    [this] { flush(); }, [this](const char* reason) { fail(reason); }, tun_offload);
}

Err Session::set_udp(bool on)
{
	if (Phase::running != phase_)
	{
		return Err::invalid;
	}
	if (control_->switching() || control_->rekeying())
	{
		return Err::busy;
	}
	if (on && Err::ok != open_udp())
	{
		events_.setting_result(false, "no UDP socket");
		return Err::ok;
	}
	return control_->set_udp(on, now());
}

void Session::set_rekey_interval(std::uint32_t seconds) noexcept
{
	settings_.rekey_interval_s = seconds;
	if (nullptr != control_)
	{
		control_->set_rekey_interval(seconds);
	}
}

void Session::set_silent_drop(bool on) noexcept
{
	settings_.udp_silent_drop = on;
}

void Session::flush_tun() noexcept
{
	if (Phase::running == phase_ && Err::io == outgoing_.flush())
	{
		fail("tun0 write error");
	}
}

void Session::flush() noexcept
{
	if (Phase::ended != phase_ && nullptr != sender_ && Err::ok != sender_->flush())
	{
		lose("the TCP connection broke");
	}
}

void Session::stop(bool send_close, ctrl::Code reason) noexcept
{
	end(send_close, reason);
}

void Session::end(bool send_close, ctrl::Code reason) noexcept
{
	if (Phase::ended == phase_)
	{
		return;
	}
	phase_ = Phase::ended;
	phase_timer_.stop();
	ticker_.stop();
	outgoing_.stop();
	if (nullptr != incoming_)
	{
		incoming_->stop();
	}
	if (nullptr != tls_ && TlsState::open == tls_->state())
	{
		if (send_close)
		{
			try
			{
				(void)sender_->send_control({ 0, ctrl::Close{ reason } });
			}
			catch (...)
			{
				logger_.debug("CLOSE could not be sent");
			}
		}
		tls_->shutdown();
	}
	if (nullptr != sender_)
	{
		(void)sender_->flush();
	}
	udp_.close();
	tcp_.close(timings_.linger_ms);
}

void Session::lose(std::string_view reason) noexcept
{
	if (Phase::ended == phase_)
	{
		return;
	}
	logger_.warn("connection lost: {}", reason);
	end(false, ctrl::Code::normal);
	try
	{
		events_.lost(reason);
	}
	catch (...)
	{
		logger_.error("connection lost, and it could not be reported");
	}
}

void Session::fail(std::string_view reason) noexcept
{
	if (Phase::ended == phase_)
	{
		return;
	}
	logger_.error("{}", reason);
	end(false, ctrl::Code::normal);
	try
	{
		events_.fatal(reason);
	}
	catch (...)
	{
		logger_.error("a fatal error could not be reported");
	}
}

void Session::fail_changed_key() noexcept
{
	const std::optional<crypto::PublicKey> offered = tls_->offered_host_key();

	try
	{
		if (known_key_ && offered)
		{
			fail(host_key_changed_text(settings_.server_ip, *known_key_, *offered));
			return;
		}
	}
	catch (...)
	{
		logger_.error("the changed host key could not be described");
	}
	fail("HOST KEY CHANGED");
}

Session::Phase Session::phase() const noexcept
{
	return phase_;
}

DataTransport Session::transport() const noexcept
{
	return (nullptr == control_) ? DataTransport::tcp : control_->transport();
}

PacketCounters Session::counters() const noexcept
{
	PacketCounters counters;

	counters.rx_packets = outgoing_.written();
	counters.rx_bytes = outgoing_.written_bytes();
	counters.dropped = outgoing_.dropped() + udp_.dropped();
	if (nullptr != sender_)
	{
		counters.tx_packets = sender_->sent();
		counters.tx_bytes = sender_->sent_bytes();
		counters.dropped += sender_->dropped();
	}
	if (nullptr != incoming_)
	{
		counters.dropped += incoming_->dropped();
	}
	return counters;
}

} // namespace vpn::client
