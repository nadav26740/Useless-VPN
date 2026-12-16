/**
 * @file server_network_setup.hpp
 * @brief The server's network changes, their undo and crash recovery
 *        (SRD/docs/11-server-os-integration.md §1, §5).
 *
 * Every step is recorded in the state file before it's made. Teardown and recovery run the same undo
 * over the record, newest first. A step whose undo fails stays recorded, so `vpn-server --cleanup`
 * can finish it later.
 */
#ifndef VPN_SERVER_SERVER_NETWORK_SETUP_HPP
#define VPN_SERVER_SERVER_NETWORK_SETUP_HPP

#include "vpn/error.hpp"
#include "vpn/os/netlink.hpp"
#include "vpn/os/state_file.hpp"
#include "vpn/server/forwarding.hpp"
#include "vpn/server/nat_table.hpp"
#include "vpn/server/server_settings.hpp"
#include "vpn/unique_fd.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

inline constexpr std::string_view SERVER_TUN_NAME = "vpns0";

/** Links of the server. Runs on the main thread. Errors put a readable message in error. */
class IServerLinks
{
public:
	IServerLinks() = default;
	virtual ~IServerLinks() = default;
	IServerLinks(const IServerLinks&) = delete;
	IServerLinks& operator=(const IServerLinks&) = delete;

	/**
	 * @brief Creates a multi-queue TUN device. The first queue fails when the device exists.
	 * @param name Device name.
	 * @param count Number of queues, at least 1.
	 * @param vnet_header Open every queue with a virtio-net header (vpn/offload.hpp).
	 * @param queues Receives the non-blocking queues. Empty on failure.
	 * @return Err::ok or Err::io.
	 */
	virtual Err open_queues(const std::string& name, std::size_t count, bool vnet_header,
	                        std::vector<UniqueFd>& queues, std::string& error) = 0;

	/** @brief As os::enable_tun_offload(). */
	virtual Err enable_offload(int queue, std::string& error) = 0;

	/** @brief As os::netlink::set_link_up(). */
	virtual Err set_up(const std::string& name, std::uint32_t mtu, std::string& error) = 0;

	/** @brief As os::netlink::add_address(). */
	virtual Err add_address(const std::string& name, const std::string& address,
	                        std::string& error) = 0;

	/** @brief As os::netlink::delete_link(): a missing link is fine. */
	virtual Err delete_link(const std::string& name, std::string& error) = 0;

	/** @brief As os::netlink::default_route(). */
	virtual Err default_route(os::netlink::Route& route, std::string& error) = 0;
};

/** The kernel's links, through /dev/net/tun and rtnetlink. */
class LinuxServerLinks final : public IServerLinks
{
public:
	LinuxServerLinks() = default;

	Err open_queues(const std::string& name, std::size_t count, bool vnet_header,
	                std::vector<UniqueFd>& queues, std::string& error) override;
	Err enable_offload(int queue, std::string& error) override;
	Err set_up(const std::string& name, std::uint32_t mtu, std::string& error) override;
	Err add_address(const std::string& name, const std::string& address,
	                std::string& error) override;
	Err delete_link(const std::string& name, std::string& error) override;
	Err default_route(os::netlink::Route& route, std::string& error) override;
};

/** The parts ServerNetworkSetup changes the system with. */
struct ServerNetworkOs
{
	IServerLinks& links;
	SysctlForwarding& forwarding;
	INatTable& nat;
};

/** Whether setup() also turns on forwarding and installs the NAT table. */
enum class Routing
{
	on,
	off /**< Only vpns0: test mode `--no-root` (SRD/docs/07-test-server.md). */
};

/** The server's network setup. Runs on the main thread. Errors put a readable message in error. */
class ServerNetworkSetup
{
public:
	/**
	 * @param os How to change the system. Must outlive this object.
	 * @param state The state file. Must outlive this object.
	 */
	ServerNetworkSetup(ServerNetworkOs os, os::StateFile& state);

	ServerNetworkSetup(const ServerNetworkSetup&) = delete;
	ServerNetworkSetup& operator=(const ServerNetworkSetup&) = delete;

	/**
	 * @brief Undoes what a crashed run left, at startup or for `--cleanup`.
	 * @param recovered Set when there was something to undo.
	 * @param error See above.
	 * @return Err::ok, or the first failure. Entries that failed stay recorded.
	 */
	Err recover(bool& recovered, std::string& error);

	/**
	 * @brief Sets up vpns0, forwarding and the NAT table (§1). On failure call teardown(): it
	 *        undoes the steps that were made.
	 * @param settings The settings.
	 * @param workers Number of workers: one vpns0 queue each.
	 * @param routing Routing::off skips the egress interface, forwarding and the NAT table.
	 * @param error See above.
	 * @return Err::ok, Err::invalid for a bad egress interface name, or Err::io.
	 */
	Err setup(const ServerSettings& settings, std::size_t workers, Routing routing,
	          std::string& error);

	/**
	 * @brief Undoes the setup, newest step first, and closes the queues.
	 * @param error See above.
	 * @return Err::ok, or the first failure. The other steps are still undone.
	 */
	Err teardown(std::string& error);

	/** @return One vpns0 queue per worker, or nothing while it's down. Owned by this object. */
	[[nodiscard]] std::vector<int> queue_fds() const;

	/**
	 * @return true when the queues have offloads: each packet comes after a virtio-net header, and
	 *         reads and writes may carry TCP and UDP packets of up to 64 KB (vpn/offload.hpp).
	 */
	[[nodiscard]] bool tun_offload() const noexcept;

	/** @return Why all offloads, or only UDP's, are off though the settings ask for them, or empty. */
	[[nodiscard]] const std::string& offload_error() const noexcept;

	/** @return The egress interface in use. */
	[[nodiscard]] const std::string& egress() const noexcept;

	/** @return Other tables' forward chains with policy drop, found by setup(), to log as warn. */
	[[nodiscard]] const std::vector<std::string>& forward_drops() const noexcept;

private:
	Err undo(const os::StateFile::Entry& entry, std::string& error);
	Err open_queues(const std::string& tun, std::size_t workers, bool offload, std::string& error);

	ServerNetworkOs os_;
	os::StateFile& state_;
	std::vector<UniqueFd> queues_;
	bool tun_offload_ = false;
	std::string offload_error_;
	std::string egress_;
	std::vector<std::string> forward_drops_;
};

} // namespace vpn::server

#endif // VPN_SERVER_SERVER_NETWORK_SETUP_HPP
