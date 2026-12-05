/**
 * @file udp_steering.hpp
 * @brief The workers' sockets, which share their ports (SRD/docs/09-server-architecture.md §1).
 *
 * Every worker has a TCP listener and a UDP socket. All of them use SO_REUSEPORT. The UDP group
 * gets a classic BPF filter that sends each datagram to the socket whose index is the worker byte
 * of its session_id. The sockets are made in worker order, because the filter picks a socket by
 * the order in which they were bound.
 */
#ifndef VPN_SERVER_UDP_STEERING_HPP
#define VPN_SERVER_UDP_STEERING_HPP

#include "vpn/error.hpp"
#include "vpn/tun_config.hpp"
#include "vpn/unique_fd.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace vpn::server
{

enum class SocketKind
{
	tcp,
	udp
};

/** One socket per worker, all on the same port. */
struct SocketGroup
{
	std::vector<UniqueFd> sockets; /**< Index = worker. Non-blocking, close-on-exec. */
	std::uint16_t port = 0;        /**< The bound port, also when 0 was asked for. */
};

/**
 * @brief Creates and binds the sockets of all workers. TCP sockets are listening, UDP sockets have
 *        the steering filter.
 * @param kind TCP or UDP.
 * @param listen Address to bind, e.g. 0.0.0.0.
 * @param port Port to bind. 0 picks a free one, which every socket of the group then uses.
 * @param count Number of workers, 1 to MAX_WORKERS.
 * @param out Receives the sockets. Unchanged on failure.
 * @param error Receives a readable message on failure.
 * @return Err::ok, Err::invalid for a bad count, or Err::io.
 */
Err open_socket_group(SocketKind kind, TunConfig::Ip4 listen, std::uint16_t port,
                      std::size_t count, SocketGroup& out, std::string& error);

} // namespace vpn::server

#endif // VPN_SERVER_UDP_STEERING_HPP
