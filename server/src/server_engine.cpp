#include "vpn/server/server_engine.hpp"

#include <arpa/inet.h>
#include <array>
#include <exception>
#include <format>
#include <netinet/in.h>
#include <sys/socket.h>
#include <type_traits>
#include <utility>
#include <variant>

namespace vpn::server
{

namespace
{

constexpr std::uint64_t MS_PER_S = 1000;

/** @return "ip:port" of an IPv4 address, or "none". */
std::string address_text(const sockaddr_in& address)
{
	std::array<char, INET_ADDRSTRLEN> ip{};

	if (AF_INET != address.sin_family ||
	    nullptr == ::inet_ntop(AF_INET, &address.sin_addr, ip.data(), ip.size()))
	{
		return "none";
	}
	return std::format("{}:{}", ip.data(), ntohs(address.sin_port));
}

/** @return Where the client's last data came from. */
std::string peer_text(DataSession& session)
{
	if (Transport::udp == session.transport)
	{
		return address_text(session.udp_peer);
	}
	sockaddr_in address{};
	int size = sizeof(address);

	if (nullptr == session.tcp ||
	    0 != uv_tcp_getpeername(session.tcp.get(), reinterpret_cast<sockaddr*>(&address), &size))
	{
		return "none";
	}
	return address_text(address);
}

void add(SessionCounters& total, const SessionCounters& more) noexcept
{
	total.rx_packets += more.rx_packets;
	total.tx_packets += more.tx_packets;
	total.dropped += more.dropped;
}

} // namespace

ServerEngine::ServerEngine(EngineSetup setup, EngineLinks links)
    : setup_(std::move(setup)), links_(links),
      pool_(POOL_SIZE + ((0 == setup_.udp_rate_mbit) ? 0 : UdpPacer::MAX_QUEUED)),
      sender_(table_, setup_.udp_fd),
      router_(setup_.worker, { setup_.network.subnet, setup_.network.subnet6 },
              links_.registry.owners(), table_, pool_, sender_,
              [this](std::uint8_t worker, std::span<const std::uint8_t> packet)
              {
	              return worker < links_.handovers.size() && worker != setup_.worker &&
	                     links_.handovers[worker]->push(packet);
              }),
      receiver_(table_, pool_, router_, setup_.allow_client_to_client),
      control_(sender_, pool_, !setup_.test.no_udp),
      context_{ setup_.worker,
                loop_,
                links_.logger,
                links_.tls,
                links_.registry,
                table_,
                sender_,
                receiver_,
                control_,
                setup_.network,
                setup_.authorized,
                {},
                std::uint64_t{ setup_.test.blackhole_s } * MS_PER_S },
      sessions_(context_), acceptor_(sessions_), sweeper_(loop_, sessions_)
{
	setup_.authorized.clear(); // the context has its own copy
	control_.set_drop_heartbeats(setup_.test.drop_heartbeats);
	sender_.set_logger(&links_.logger);
	sender_.set_udp_gso(setup_.udp_gso);
	context_.events.up = [this](const std::string& name, const TunConfig::Ip4& ip)
	{ send_event(worker::SessionUp{ name, ip }); };
	context_.events.down = [this](const std::string& name, ctrl::Code reason,
	                              const SessionCounters& counters)
	{
		add(ended_, counters);
		send_event(worker::SessionDown{ name, reason });
	};
	context_.events.replaced_elsewhere = [this](const SessionPlace& place)
	{ send_event(worker::Replaced{ place }); };
}

ServerEngine::~ServerEngine()
{
	stop();
	sessions_.reap();
}

void ServerEngine::run() noexcept
{
	set_thread_name("net"); // the name SRD/docs/07-test-server.md §3 shows
	std::string reason;

	try
	{
		if (Err::ok != start(reason))
		{
			send_event(worker::Fatal{ std::format("worker {}: {}", setup_.worker, reason) });
			stop();
		}
	}
	catch (const std::exception& error)
	{
		send_event(worker::Fatal{ std::format("worker {}: {}", setup_.worker, error.what()) });
		stop();
	}
	while (0 != uv_run(loop_.get(), UV_RUN_DEFAULT))
	{
	}
	sessions_.reap();
	send_event(worker::Stopped{});
}

Err ServerEngine::start(std::string& reason)
{
	int tun_fd = setup_.tun_fd;
	const FatalHandler on_fatal = [this](const char* why)
	{ send_event(worker::Fatal{ std::format("worker {}: {}", setup_.worker, why) }); };

	if (setup_.test.no_tun)
	{
		TunConfig::Ip4 own = setup_.network.subnet;
		std::optional<std::array<std::uint8_t, 16>> own6 = setup_.network.subnet6;

		own.back() = 1;
		if (own6)
		{
			own6->back() = 1;
		}
		echo_ = std::make_unique<EchoTun>(own, own6);
		if (Err::ok != echo_->start(loop_))
		{
			reason = "can't start the echo stand-in for vpns0";
			return Err::io;
		}
		tun_fd = echo_->worker_fd();
	}
	const bool offload = setup_.tun_offload && nullptr == echo_; // the echo stand-in is plain
	if (Err::ok != router_.start(loop_, tun_fd, on_fatal, offload))
	{
		reason = "can't watch vpns0";
		return Err::io;
	}
	if (Err::ok != receiver_.start(loop_, setup_.udp_fd, tun_fd,
	                               [this](DataSession& session, const ctrl::Message& message)
	                               { control_.on_udp(session, message); },
	                               on_fatal, offload, setup_.udp_gro))
	{
		reason = "can't watch the UDP socket";
		return Err::io;
	}
	if (0 != setup_.udp_rate_mbit)
	{
		sender_.pace_udp(loop_, setup_.udp_rate_mbit);
	}
	HandoverQueue& own_queue = *links_.handovers[setup_.worker];

	if (Err::ok != own_queue.attach(loop_, [this](std::span<const std::uint8_t> packet)
	                                { (void)router_.deliver_handover(packet); }))
	{
		reason = "can't attach the handover queue";
		return Err::io;
	}
	if (Err::ok != links_.bridge.commands.attach(loop_, [this](worker::Command command)
	                                             { on_command(std::move(command)); }))
	{
		reason = "can't attach the bridge";
		return Err::io;
	}
	if (Err::ok != acceptor_.start(setup_.tcp_fd))
	{
		reason = "can't accept on the TCP socket";
		return Err::io;
	}
	sweeper_.start();
	return Err::ok;
}

void ServerEngine::on_command(worker::Command command)
{
	try
	{
		std::visit(
		    [this](auto& body)
		    {
			    using Body = std::decay_t<decltype(body)>;

			    if constexpr (std::is_same_v<Body, worker::SetAuthorized>)
			    {
				    sessions_.set_authorized(std::move(body.keys));
			    }
			    else if constexpr (std::is_same_v<Body, worker::EndSession>)
			    {
				    (void)sessions_.end_at(body.place, body.how, body.code);
				    sender_.flush();
			    }
			    else if constexpr (std::is_same_v<Body, worker::QueryStatus>)
			    {
				    send_event(status(body.query));
			    }
			    else if constexpr (std::is_same_v<Body, worker::QuerySessions>)
			    {
				    send_event(session_rows(body.query));
			    }
			    else
			    {
				    static_assert(std::is_same_v<Body, worker::Stop>);
				    stop();
			    }
		    },
		    command);
	}
	catch (const std::exception& error)
	{
		links_.logger.error("worker {}: a command failed: {}", setup_.worker, error.what());
	}
}

void ServerEngine::stop() noexcept
{
	if (stopping_)
	{
		return;
	}
	stopping_ = true;
	sweeper_.stop();
	acceptor_.stop();
	router_.stop();
	receiver_.stop();
	links_.handovers[setup_.worker]->detach();
	links_.bridge.commands.detach();
	if (nullptr != echo_)
	{
		echo_->stop();
	}
	sessions_.end_all(ctrl::Code::shutdown);
	sender_.flush();
	sender_.stop_pacing();
	sessions_.reap_later();
}

void ServerEngine::send_event(worker::Event event) noexcept
{
	try
	{
		(void)links_.bridge.events.send(std::move(event));
	}
	catch (const std::exception&)
	{
		links_.logger.error("worker {}: an event to main was lost", setup_.worker);
	}
}

worker::StatusResult ServerEngine::status(std::uint64_t query)
{
	worker::StatusResult result{ query, 0, 0, 0, 0 };
	SessionCounters total = ended_;

	sessions_.for_each(
	    [&](ServerSession& session)
	    {
		    if (ServerSession::State::open == session.state())
		    {
			    ++result.sessions;
			    add(total, session.data().counters);
		    }
	    });
	result.rx_packets = total.rx_packets;
	result.tx_packets = total.tx_packets;
	// The worker that hands a packet over counts it when the queue is full, so the queue's own
	// count is only for the log.
	result.dropped =
	    total.dropped + router_.dropped() + receiver_.dropped() + control_.dropped_pongs();
	links_.logger.debug("worker {}: dropped {}: sessions {}, routing {}, receiving {} (vpns0 full {}); "
	                    "UDP socket refused {}, handover queue full {}, pacing queue full {}",
	                    setup_.worker, result.dropped, total.dropped, router_.dropped(),
	                    receiver_.dropped(), receiver_.tun_dropped(), sender_.refused(),
	                    links_.handovers[setup_.worker]->dropped(), sender_.pacing_dropped());
	return result;
}

worker::SessionsResult ServerEngine::session_rows(std::uint64_t query)
{
	worker::SessionsResult result{ query, {} };

	sessions_.for_each(
	    [&](ServerSession& session)
	    {
		    if (ServerSession::State::open != session.state() || !session.key())
		    {
			    return;
		    }
		    DataSession& data = session.data();

		    result.rows.push_back({ session.name(), *session.key(), data.tun_ip, data.tun_ip6,
		                            peer_text(data), data.transport, session.since(),
		                            data.counters.rx_packets, data.counters.tx_packets,
		                            session.peer() });
	    });
	return result;
}

} // namespace vpn::server
