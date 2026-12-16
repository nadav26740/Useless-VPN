/**
 * @file network_setup.hpp
 * @brief The client's network changes, their undo and crash recovery
 *        (SRD/docs/05-os-integration.md).
 *
 * Every step is recorded in the state file before it's made. Teardown and crash recovery run the
 * same undo over the recorded entries, newest first, and every undo step succeeds when there is
 * nothing left to undo.
 */
#ifndef VPN_CLIENT_NETWORK_SETUP_HPP
#define VPN_CLIENT_NETWORK_SETUP_HPP

#include "vpn/client/dns.hpp"
#include "vpn/client/killswitch.hpp"
#include "vpn/client/route.hpp"
#include "vpn/client/settings.hpp"
#include "vpn/error.hpp"
#include "vpn/os/state_file.hpp"
#include "vpn/tun_config.hpp"
#include "vpn/unique_fd.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace vpn::client
{

inline constexpr std::string_view TUN_NAME = "tun0";

/** tun0. Runs on the main thread. Errors put a readable message in error. */
class ITunDevice
{
public:
	ITunDevice() = default;
	virtual ~ITunDevice() = default;
	ITunDevice(const ITunDevice&) = delete;
	ITunDevice& operator=(const ITunDevice&) = delete;

	/**
	 * @brief Creates the device. It lives until destroy().
	 * @param name Device name.
	 * @param vnet_header Open it with IFF_VNET_HDR: every read and write starts with a virtio-net
	 *        header (vpn/offload.hpp).
	 * @param error See above.
	 * @return Err::ok or Err::io.
	 */
	virtual Err open(const std::string& name, bool vnet_header, std::string& error) = 0;

	/**
	 * @brief Turns on the offloads of a device opened with a virtio-net header.
	 * @param error Says what is missing, also when only the UDP offloads are.
	 * @return Err::ok, or Err::io when the kernel refuses them.
	 */
	virtual Err enable_offload(std::string& error) = 0;

	/** @return The open device's descriptor, or -1. */
	[[nodiscard]] virtual int fd() const noexcept = 0;

	/** @brief Sets the MTU and brings the device up. @return Err::ok or Err::io. */
	virtual Err set_up(const std::string& name, std::uint32_t mtu, std::string& error) = 0;

	/** @brief Adds "ip/prefix". @return Err::ok, Err::invalid or Err::io. */
	virtual Err add_address(const std::string& name, const std::string& address,
	                        std::string& error) = 0;

	/** @brief Removes "ip/prefix". A missing one is fine. @return Err::ok, Err::invalid or Err::io. */
	virtual Err delete_address(const std::string& name, const std::string& address,
	                           std::string& error) = 0;

	/**
	 * @brief Closes the descriptor, which deletes the device. A device this object doesn't hold is
	 *        left alone: a crashed run's device is gone already, and another program's must stay.
	 * @return Err::ok or Err::io.
	 */
	virtual Err destroy(const std::string& name, std::string& error) = 0;
};

/** tun0 through /dev/net/tun and rtnetlink. */
class LinuxTun final : public ITunDevice
{
public:
	LinuxTun() = default;

	Err open(const std::string& name, bool vnet_header, std::string& error) override;
	Err enable_offload(std::string& error) override;
	[[nodiscard]] int fd() const noexcept override;
	Err set_up(const std::string& name, std::uint32_t mtu, std::string& error) override;
	Err add_address(const std::string& name, const std::string& address,
	                std::string& error) override;
	Err delete_address(const std::string& name, const std::string& address,
	                   std::string& error) override;
	Err destroy(const std::string& name, std::string& error) override;

private:
	UniqueFd fd_;
};

/** The parts NetworkSetup changes the system with. */
struct NetworkOs
{
	ITunDevice& tun;
	IRouteManager& routes;
	IDnsManager& dns;
	IKillSwitch& kill_switch;
};

/**
 * @brief Checks the privileges at startup (§7): root, or CAP_NET_ADMIN and, when
 *        tunnel.dns_servers is set, a writable resolv.conf.
 * @param settings The settings.
 * @param resolv_conf Normally /etc/resolv.conf.
 * @return Err::ok, or Err::invalid when the client can't change the network.
 */
Err check_privileges(const Settings& settings, const std::string& resolv_conf);

/** The client's network setup. Runs on the main thread. Errors put a readable message in error. */
class NetworkSetup
{
public:
	/**
	 * @param os How to change the system. Must outlive this object.
	 * @param state The state file. Must outlive this object.
	 */
	NetworkSetup(NetworkOs os, os::StateFile& state);

	NetworkSetup(const NetworkSetup&) = delete;
	NetworkSetup& operator=(const NetworkSetup&) = delete;

	/**
	 * @brief Undoes what a crashed run left, at startup.
	 * @param recovered Set when there was something to undo.
	 * @param error See above.
	 * @return Err::ok, or the first failure. Entries that failed stay in the state file.
	 */
	Err recover(bool& recovered, std::string& error);

	/**
	 * @brief Sets up the tunnel for a session (§1). When it's still up from the last session (the
	 *        kill switch kept it), only the addresses, MTU, IPv6 mode and DNS follow the new config.
	 *        On failure call teardown(false): it undoes the steps that were made.
	 * @param settings The settings.
	 * @param config The session's TUN_CONFIG.
	 * @param error See above.
	 * @return Err::ok, Err::invalid for a config that can't be applied, or Err::io.
	 */
	Err setup(const Settings& settings, const TunConfig& config, std::string& error);

	/**
	 * @brief Undoes the setup, newest step first.
	 * @param keep_for_kill_switch Keep everything, for a reconnect with the kill switch on.
	 * @param error See above.
	 * @return Err::ok, or the first failure. The other steps are still undone.
	 */
	Err teardown(bool keep_for_kill_switch, std::string& error);

	/**
	 * @brief Follows a change of tunnel.dns_servers. Does nothing while the tunnel is down.
	 * @return Err::ok or Err::io.
	 */
	Err apply_dns(const Settings& settings, std::string& error);

	/**
	 * @brief Follows a change of tunnel.kill_switch. Does nothing while the tunnel is down.
	 * @return Err::ok or Err::io.
	 */
	Err apply_kill_switch(const Settings& settings, std::string& error);

	/** @return Whether tun0 is up. */
	[[nodiscard]] bool active() const noexcept;

	/** @return tun0's descriptor while it's up, otherwise -1. */
	[[nodiscard]] int tun_fd() const noexcept;

	/** @return Whether tun0 is up with offloads (`tunnel.tun_offload`, SRD/docs/05 §2). */
	[[nodiscard]] bool tun_offload() const noexcept;

	/** @return Why tun0 lacks all offloads, or only UDP's, though the settings ask for them, or empty. */
	[[nodiscard]] const std::string& offload_error() const noexcept;

private:
	Err update(const Settings& settings, const TunConfig& config, std::string& error);
	Err open_tun(const std::string& tun, bool offload, std::string& error);
	Err configure_tun(const TunConfig& config, std::string& error);
	Err restore_tun_routes(std::string& error);
	std::string ipv6_mode(const TunConfig& config);
	Err set_ipv6_mode(const std::string& mode, std::string& error);
	Err undo(const os::StateFile::Entry& entry, std::string& error);
	Err delete_tun_routes(bool unreachable, std::string_view first, std::string_view second,
	                      std::string& error);

	NetworkOs os_;
	os::StateFile& state_;
	bool active_ = false;
	bool tun_offload_ = false;
	std::string offload_error_;
	TunConfig config_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_NETWORK_SETUP_HPP
