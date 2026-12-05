#include "vpn/server/udp_steering.hpp"

#include "vpn/protocol.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <linux/filter.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace vpn::server
{

namespace
{

constexpr int BACKLOG = 128;

template <class T>
bool set_option(int fd, int level, int name, const T& value)
{
	return 0 == ::setsockopt(fd, level, name, &value, sizeof(value));
}

/** @brief Opens and binds one socket. @return The socket, or none and a message on failure. */
UniqueFd open_one(SocketKind kind, sockaddr_in& address, std::string& error)
{
	const int type = (SocketKind::tcp == kind) ? SOCK_STREAM : SOCK_DGRAM;
	UniqueFd fd(::socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	socklen_t size = sizeof(address);

	if (!fd || !set_option(fd.get(), SOL_SOCKET, SO_REUSEPORT, 1) ||
	    (SocketKind::tcp == kind && !set_option(fd.get(), SOL_SOCKET, SO_REUSEADDR, 1)) ||
	    0 != ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) ||
	    0 != ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&address), &size) ||
	    (SocketKind::tcp == kind && 0 != ::listen(fd.get(), BACKLOG)))
	{
		error = std::string("can't open the ") + (SocketKind::tcp == kind ? "TCP" : "UDP") +
		        " socket on port " + std::to_string(ntohs(address.sin_port)) + ": " +
		        std::strerror(errno);
		fd.reset();
	}
	return fd;
}

} // namespace

Err open_socket_group(SocketKind kind, TunConfig::Ip4 listen, std::uint16_t port,
                      std::size_t count, SocketGroup& out, std::string& error)
{
	SocketGroup group;
	sockaddr_in address = {};

	if (0 == count || proto::MAX_WORKERS < count)
	{
		error = "bad number of workers";
		return Err::invalid;
	}
	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	std::memcpy(&address.sin_addr, listen.data(), listen.size());
	for (std::size_t worker = 0; count > worker; ++worker)
	{
		UniqueFd fd = open_one(kind, address, error);

		if (!fd)
		{
			return Err::io;
		}
		group.sockets.push_back(std::move(fd));
	}
	if (SocketKind::udp == kind)
	{
		// Loads the worker byte of the UDP payload and returns it as the socket index. The kernel
		// falls back to its hash for an index without a socket.
		std::array<sock_filter, 2> steering{ {
			{ BPF_LD | BPF_B | BPF_ABS, 0, 0, proto::UDP_WORKER_BYTE },
			{ BPF_RET | BPF_A, 0, 0, 0 },
		} };
		const sock_fprog program{ static_cast<unsigned short>(steering.size()), steering.data() };

		if (!set_option(group.sockets.front().get(), SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, program))
		{
			error = std::string("can't attach the UDP steering filter: ") + std::strerror(errno);
			return Err::io;
		}
	}
	group.port = ntohs(address.sin_port);
	out = std::move(group);
	return Err::ok;
}

} // namespace vpn::server
