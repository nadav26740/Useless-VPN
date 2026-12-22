/**
 * @file net_engine.hpp
 * @brief The client's network thread: bridge commands in, events out
 *        (SRD/docs/03-client-architecture.md §2–§3).
 */
#ifndef VPN_CLIENT_NET_ENGINE_HPP
#define VPN_CLIENT_NET_ENGINE_HPP

#include "vpn/buffer.hpp"
#include "vpn/client/net_messages.hpp"
#include "vpn/client/session.hpp"
#include "vpn/error.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"

#include <memory>
#include <string_view>

namespace vpn::client
{

/**
 * Runs sessions for main. Lives on the network thread with its loop. After STOP with send_close
 * it stops taking commands, so the loop ends once the last bytes are out.
 */
class NetEngine final : private ISessionEvents
{
public:
	/** Buffers for packets in flight. */
	static constexpr std::size_t POOL_SIZE = 512;

	/**
	 * @param loop The network thread's loop. Must outlive the engine.
	 * @param bridge The bridge to main. Must outlive the engine.
	 * @param logger Thread-safe logger. Must outlive the engine.
	 * @param timings Timeouts.
	 */
	NetEngine(loop::EventLoop& loop, NetBridge& bridge, Logger& logger, const NetTimings& timings = {});
	~NetEngine() override;

	NetEngine(const NetEngine&) = delete;
	NetEngine& operator=(const NetEngine&) = delete;

	/**
	 * @brief Starts taking commands. Call on the network thread.
	 * @return Err::ok, or the error of Channel::attach().
	 */
	Err start();

private:
	void on_command(net::Command command) noexcept;
	void connect(const net::Connect& command);
	void start_data(const net::StartData& command);
	void apply(const net::ApplySetting& command);
	void stop(const net::Stop& command);
	void end_session() noexcept;
	void post(net::Event event) noexcept;

	// ISessionEvents
	void established(const TunConfig& config, DataTransport transport,
	                 const PeerInfo& server) override;
	void setting_result(bool applied, std::string_view reason) override;
	void transport_changed(DataTransport transport, std::string_view reason) override;
	void fingerprint(const TunConfig::Ip4& server_ip, const crypto::PublicKey& key) override;
	void lost(std::string_view reason) override;
	void fatal(std::string_view reason) override;

	loop::EventLoop& loop_;
	NetBridge& bridge_;
	Logger& logger_;
	NetTimings timings_;
	BufferPool pool_{ POOL_SIZE };
	Settings settings_;
	std::unique_ptr<Session> session_;
	PacketCounters totals_; // of the sessions that have ended
};

} // namespace vpn::client

#endif // VPN_CLIENT_NET_ENGINE_HPP
