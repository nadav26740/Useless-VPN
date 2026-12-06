// A ServerEngine on its own thread, driven through its bridge (SRD/docs/09-server-architecture.md §2).
#include "test_main.hpp"
#include "vpn/crypto.hpp"
#include "vpn/server/server_engine.hpp"
#include "vpn/server/udp_steering.hpp"

#include <algorithm>
#include <functional>
#include <poll.h>
#include <thread>
#include <variant>
#include <vector>

using namespace vpn;
namespace worker = server::worker;

namespace
{

constexpr int WAIT_MS = 5000;

struct QuietLogger final : public Logger
{
	[[nodiscard]] bool enabled(LogLevel /*level*/) const noexcept override
	{
		return false;
	}

	void write(LogLevel /*level*/, std::string_view /*message*/) noexcept override
	{
	}
};

/** Main's side: one worker in --no-tun mode on 127.0.0.1. */
struct Main
{
	QuietLogger logger;
	loop::EventLoop loop;
	crypto::SecretKey seed;
	std::unique_ptr<TlsContext> tls;
	server::SessionRegistry registry{ {} };
	std::vector<std::unique_ptr<server::HandoverQueue>> handovers;
	server::WorkerBridge bridge;
	server::SocketGroup tcp;
	server::SocketGroup udp;
	std::vector<worker::Event> events;
	std::thread thread;

	explicit Main(bool break_tcp = false)
	{
		std::string error;

		EXPECT_EQ(Err::ok, crypto::random_bytes(seed.span()));
		tls = TlsContext::create(TlsRole::server, seed);
		handovers.push_back(std::make_unique<server::HandoverQueue>(4));
		EXPECT_EQ(Err::ok, server::open_socket_group(server::SocketKind::tcp, { 127, 0, 0, 1 }, 0, 1,
		                                             tcp, error));
		EXPECT_EQ(Err::ok, server::open_socket_group(server::SocketKind::udp, { 127, 0, 0, 1 }, 0, 1,
		                                             udp, error));
		EXPECT_EQ(Err::ok, bridge.events.attach(loop, [this](worker::Event event)
		                                        { events.push_back(std::move(event)); }));
		server::EngineSetup setup;

		setup.tcp_fd = break_tcp ? -1 : tcp.sockets[0].get();
		setup.udp_fd = udp.sockets[0].get();
		setup.network = { { 10, 8, 0, 0 }, 1400, std::nullopt, {} };
		setup.test.no_tun = true;
		thread = std::thread(
		    [this, setup]() mutable
		    {
			    server::ServerEngine engine(std::move(setup),
			                                { logger, *tls, registry, handovers, bridge });

			    engine.run();
		    });
	}

	~Main()
	{
		(void)bridge.commands.send(worker::Stop{});
		thread.join();
		bridge.events.detach();
	}

	Main(const Main&) = delete;
	Main& operator=(const Main&) = delete;

	/** @return The first event of that type, after running the loop until it arrives. */
	template <class Event>
	const Event* wait_for()
	{
		for (int waited = 0; WAIT_MS > waited; ++waited)
		{
			(void)uv_run(loop.get(), UV_RUN_NOWAIT);
			for (const worker::Event& event : events)
			{
				if (const auto* const found = std::get_if<Event>(&event))
				{
					return found;
				}
			}
			(void)::poll(nullptr, 0, 1);
		}
		return nullptr;
	}
};

} // namespace

TEST(queries_are_answered_with_their_id)
{
	Main main;

	ASSERT_EQ(Err::ok, main.bridge.commands.send(worker::QueryStatus{ 7 }));
	const auto* const status = main.wait_for<worker::StatusResult>();

	ASSERT_TRUE(nullptr != status);
	EXPECT_EQ(7U, status->query);
	EXPECT_EQ(0U, status->sessions);
	EXPECT_EQ(0U, status->rx_packets);

	ASSERT_EQ(Err::ok, main.bridge.commands.send(worker::QuerySessions{ 8 }));
	const auto* const sessions = main.wait_for<worker::SessionsResult>();

	ASSERT_TRUE(nullptr != sessions);
	EXPECT_EQ(8U, sessions->query);
	EXPECT_TRUE(sessions->rows.empty());
}

TEST(stop_ends_with_stopped)
{
	Main main;

	ASSERT_EQ(Err::ok, main.bridge.commands.send(worker::EndSession{}));          // nothing to end
	ASSERT_EQ(Err::ok, main.bridge.commands.send(worker::SetAuthorized{}));
	ASSERT_EQ(Err::ok, main.bridge.commands.send(worker::Stop{}));
	ASSERT_TRUE(nullptr != main.wait_for<worker::Stopped>());
	// STOPPED is the last event, so everything has arrived.
	EXPECT_TRUE(std::ranges::none_of(main.events, [](const worker::Event& event)
	                                 { return std::holds_alternative<worker::Fatal>(event); }));
	EXPECT_TRUE(std::holds_alternative<worker::Stopped>(main.events.back()));
}

TEST(a_start_failure_sends_fatal_then_stopped)
{
	Main main(true);

	const auto* const fatal = main.wait_for<worker::Fatal>();

	ASSERT_TRUE(nullptr != fatal);
	EXPECT_TRUE(std::string::npos != fatal->reason.find("TCP"));
	ASSERT_TRUE(nullptr != main.wait_for<worker::Stopped>()); // without a STOP
	EXPECT_EQ(Err::closed, main.bridge.commands.send(worker::QueryStatus{ 1 }));
}
