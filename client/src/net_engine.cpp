#include "vpn/client/net_engine.hpp"

#include "vpn/keyfile.hpp"

#include <format>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>

namespace vpn::client
{

namespace
{

constexpr std::string_view UDP_ENABLED = "tunnel.udp_enabled";
constexpr std::string_view UDP_SILENT_DROP = "tunnel.udp_silent_drop";
constexpr std::string_view REKEY_INTERVAL = "tunnel.rekey_interval_s";

} // namespace

NetEngine::NetEngine(loop::EventLoop& loop, NetBridge& bridge, Logger& logger,
                     const NetTimings& timings)
    : loop_(loop), bridge_(bridge), logger_(logger), timings_(timings)
{
}

NetEngine::~NetEngine()
{
	bridge_.commands.detach();
	end_session();
}

Err NetEngine::start()
{
	return bridge_.commands.attach(loop_, [this](net::Command command)
	                               { on_command(std::move(command)); });
}

void NetEngine::post(net::Event event) noexcept
{
	try
	{
		if (Err::ok != bridge_.events.send(std::move(event)))
		{
			logger_.warn("main no longer takes events");
		}
	}
	catch (...)
	{
		logger_.error("an event to main was lost");
	}
}

void NetEngine::on_command(net::Command command) noexcept
{
	// Commands run outside every session callback, so a session can be destroyed here.
	try
	{
		std::visit(
		    [this](auto& body)
		    {
			    using Body = std::decay_t<decltype(body)>;

			    if constexpr (std::is_same_v<Body, net::Connect>)
			    {
				    connect(body);
			    }
			    else if constexpr (std::is_same_v<Body, net::StartData>)
			    {
				    start_data(body);
			    }
			    else if constexpr (std::is_same_v<Body, net::ApplySetting>)
			    {
				    apply(body);
			    }
			    else if constexpr (std::is_same_v<Body, net::QueryStats>)
			    {
				    PacketCounters counters = totals_;

				    if (nullptr != session_)
				    {
					    counters += session_->counters();
				    }
				    post(net::Stats{ body.query, counters });
			    }
			    else
			    {
				    stop(body);
			    }
		    },
		    command);
	}
	catch (...)
	{
		end_session();
		post(net::Fatal{ "the network thread failed" });
	}
}

void NetEngine::connect(const net::Connect& command)
{
	crypto::SecretKey seed;

	end_session(); // a session left over after FINGERPRINT_REQUEST
	settings_ = command.settings;
	if (const Err err = keyfile::load_seed(settings_.client_key, command.key_owner, seed); Err::ok != err)
	{
		post(net::Fatal{ std::format("the client key {} can't be used: {}", settings_.client_key,
		                             to_string(err)) });
		return;
	}
	session_ = std::make_unique<Session>(loop_, pool_, logger_, timings_,
	                                    static_cast<ISessionEvents&>(*this));
	switch (session_->start(settings_, seed, command.host_key))
	{
	case Err::ok:
		return;
	case Err::crypto:
		post(net::Fatal{ "TLS can't be set up with the client key" });
		return;
	default:
		post(net::ConnectionLost{ "the TCP connection couldn't start" });
		return;
	}
}

void NetEngine::start_data(const net::StartData& command)
{
	if (nullptr == session_ || Session::Phase::running != session_->phase())
	{
		return; // the session ended meanwhile, and main hears about it
	}
	if (Err::ok != session_->start_data(command.tun_fd, command.tun_offload))
	{
		session_->stop(true, ctrl::Code::internal);
		post(net::Fatal{ "tun0 can't be watched" });
	}
}

void NetEngine::apply(const net::ApplySetting& command)
{
	const SettingDescriptor* const descriptor = find_setting(command.key);
	const bool udp = UDP_ENABLED == command.key;

	if (nullptr == descriptor ||
	    (!udp && UDP_SILENT_DROP != command.key && REKEY_INTERVAL != command.key))
	{
		logger_.warn("APPLY_SETTING for {} is ignored", command.key);
		return;
	}
	Settings changed = settings_;

	if (std::string refused = descriptor->parse(changed, command.value); !refused.empty())
	{
		if (udp)
		{
			post(net::SettingResult{ command.key, false, std::move(refused) });
		}
		return;
	}
	const bool running = nullptr != session_ && Session::Phase::running == session_->phase();

	if (!udp)
	{
		settings_ = std::move(changed);
		if (nullptr != session_)
		{
			session_->set_silent_drop(settings_.udp_silent_drop);
			session_->set_rekey_interval(settings_.rekey_interval_s);
		}
		return;
	}
	if (!running)
	{
		settings_ = std::move(changed); // used from the next connection
		post(net::SettingResult{ command.key, true, {} });
		return;
	}
	switch (session_->set_udp(changed.udp_enabled))
	{
	case Err::ok:
		settings_ = std::move(changed); // setting_result() follows
		return;
	case Err::busy:
		post(net::SettingResult{ command.key, false, "busy: a switch or rekey runs" });
		return;
	default:
		post(net::SettingResult{ command.key, false, "not connected" });
		return;
	}
}

void NetEngine::stop(const net::Stop& command)
{
	if (nullptr != session_)
	{
		session_->stop(command.send_close, command.reason);
		end_session(); // the keys are wiped here
	}
	post(net::Stopped{});
	if (command.send_close)
	{
		bridge_.commands.detach(); // the loop ends once the last bytes are out
	}
}

void NetEngine::end_session() noexcept
{
	if (nullptr != session_)
	{
		totals_ += session_->counters();
		session_.reset();
	}
}

void NetEngine::established(const TunConfig& config, DataTransport transport,
                            const PeerInfo& server)
{
	logger_.info("session established over {}, protocol {}, server version {}, key exchange {}",
	             to_string(transport), static_cast<unsigned>(server.protocol),
	             server.software_version.empty() ? "unknown" : server.software_version,
	             to_string(server.key_exchange));
	post(net::SessionEstablished{ config, transport, server });
}

void NetEngine::setting_result(bool applied, std::string_view reason)
{
	post(net::SettingResult{ std::string(UDP_ENABLED), applied, std::string(reason) });
}

void NetEngine::transport_changed(DataTransport transport, std::string_view reason)
{
	post(net::TransportChanged{ transport, std::string(reason) });
}

void NetEngine::fingerprint(const TunConfig::Ip4& server_ip, const crypto::PublicKey& key)
{
	post(net::FingerprintRequest{ server_ip, key });
}

void NetEngine::lost(std::string_view reason)
{
	post(net::ConnectionLost{ std::string(reason) });
}

void NetEngine::fatal(std::string_view reason)
{
	post(net::Fatal{ std::string(reason) });
}

} // namespace vpn::client
