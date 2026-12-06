/**
 * @file test_options.hpp
 * @brief The test-mode flags of `vpn-server` (SRD/docs/07-test-server.md). Only Debug builds parse
 *        them from the command line; elsewhere they keep their defaults, which change nothing.
 */
#ifndef VPN_SERVER_TEST_OPTIONS_HPP
#define VPN_SERVER_TEST_OPTIONS_HPP

#include <cstdint>

namespace vpn::server
{

struct TestOptions
{
	bool no_udp = false;               /**< `--no-udp`: UDP_REGISTER gets ERROR UDP_UNAVAILABLE. */
	std::uint32_t drop_heartbeats = 0; /**< `--drop-heartbeats <n>`: per session. */
	std::uint32_t blackhole_s = 0;     /**< `--blackhole <s>`: silence after each TUN_CONFIG. */
	bool no_root = false;              /**< `--no-root`: no root check, drop, forwarding or NAT. */
	bool no_tun = false;               /**< `--no-tun`: no vpns0; ping replies from the server. */
};

} // namespace vpn::server

#endif // VPN_SERVER_TEST_OPTIONS_HPP
