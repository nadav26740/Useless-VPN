/**
 * @file server_engine.hpp
 * @brief One worker of the server (SRD/docs/09-server-architecture.md §1–§6): its loop, sessions and
 *        data path, driven by main through a WorkerBridge.
 */
#ifndef VPN_SERVER_SERVER_ENGINE_HPP
#define VPN_SERVER_SERVER_ENGINE_HPP

#include "vpn/buffer.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/server/acceptor.hpp"
#include "vpn/server/client_receiver.hpp"
#include "vpn/server/echo_tun.hpp"
#include "vpn/server/handover.hpp"
#include "vpn/server/server_sender.hpp"
#include "vpn/server/server_session.hpp"
#include "vpn/server/session_control.hpp"
#include "vpn/server/session_registry.hpp"
#include "vpn/server/sweeper.hpp"
#include "vpn/server/test_options.hpp"
#include "vpn/server/tun_router.hpp"
#include "vpn/server/worker_messages.hpp"
#include "vpn/tls_session.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace vpn::server
{

/** What belongs to one worker. The file descriptors stay owned by the caller. */
struct EngineSetup
{
	std::uint8_t worker = 0;
	int tcp_fd = -1; /**< Listening TCP socket, non-blocking. */
	int udp_fd = -1; /**< UDP socket, non-blocking. */
	int tun_fd = -1; /**< vpns0 queue. Ignored with test.no_tun. */
	SessionNetwork network;
	bool allow_client_to_client = false;
	AuthorizedKeys authorized;
	TestOptions test;
	bool tun_offload = false; /**< The vpns0 queue has offloads (vpn/offload.hpp). */
	bool udp_gso = false;     /**< Send with UDP GSO (vpn/os/udp_io.hpp). */
	bool udp_gro = false;     /**< udp_fd has UDP_GRO. */
	std::uint32_t udp_rate_mbit = 0; /**< To each client over UDP. 0: no limit. */
};

/** What the workers share with main. Everything must outlive the engine. */
struct EngineLinks
{
	Logger& logger;
	const TlsContext& tls;
	SessionRegistry& registry;
	std::span<const std::unique_ptr<HandoverQueue>> handovers; /**< Index = worker. */
	WorkerBridge& bridge;                                       /**< This worker's bridge. */
};

/**
 * A worker. Construct it and call run() on the worker's own thread; the loop belongs to that thread.
 * @code
 * std::thread thread([&] { ServerEngine engine(setup, links); engine.run(); });
 * @endcode
 */
class ServerEngine
{
public:
	/** Buffers of a worker. With pacing it has UdpPacer::MAX_QUEUED more. */
	static constexpr std::size_t POOL_SIZE = 1024;

	/**
	 * @brief Builds the worker. Nothing runs until run(). Throws std::bad_alloc, or
	 *        std::runtime_error when libuv fails.
	 * @param setup This worker's sockets, network and keys.
	 * @param links What it shares with main.
	 */
	ServerEngine(EngineSetup setup, EngineLinks links);

	ServerEngine(const ServerEngine&) = delete;
	ServerEngine& operator=(const ServerEngine&) = delete;
	~ServerEngine();

	/**
	 * @brief Serves until STOP, then sends STOPPED. A start failure sends FATAL first, then STOPPED
	 *        without waiting for STOP. Never throws.
	 */
	void run() noexcept;

private:
	Err start(std::string& reason);
	void on_command(worker::Command command);
	void stop() noexcept;
	void send_event(worker::Event event) noexcept;
	[[nodiscard]] worker::StatusResult status(std::uint64_t query);
	[[nodiscard]] worker::SessionsResult session_rows(std::uint64_t query);

	EngineSetup setup_;
	EngineLinks links_;
	loop::EventLoop loop_;
	std::unique_ptr<EchoTun> echo_; // before the users of its socket, so it closes after them
	BufferPool pool_;
	SessionTable table_{};
	ServerSender sender_;
	TunRouter router_;
	ClientReceiver receiver_;
	SessionControl control_;
	WorkerContext context_;
	SessionSet sessions_;
	Acceptor acceptor_;
	Sweeper sweeper_;
	SessionCounters ended_; // totals of the sessions that have ended
	bool stopping_ = false;
};

} // namespace vpn::server

#endif // VPN_SERVER_SERVER_ENGINE_HPP
