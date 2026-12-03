/**
 * @file line_server.hpp
 * @brief The Unix-socket text-line server behind the client's control socket and the server's admin
 *        socket (SRD/docs/04-config-and-control.md §4, SRD/docs/10-server-config-and-admin.md §6).
 */
#ifndef VPN_LOOP_LINE_SERVER_HPP
#define VPN_LOOP_LINE_SERVER_HPP

#include "vpn/error.hpp"
#include "vpn/line_proto.hpp"
#include "vpn/loop/uv.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace vpn::loop
{

/**
 * Runs a table of commands for several clients.
 *
 * Every command gets exactly one reply, in order. The handler calls reply() or reply_rows() before
 * it returns or at any later time, and the client's next commands wait until then. An unknown
 * command gets "ERR bad_command". A line that is too long gets "ERR line_too_long", and the client
 * is disconnected.
 *
 * While more than MAX_QUEUED bytes wait for a client that doesn't read, its commands wait too, and
 * the next event disconnects it. A client that only closes its sending side still gets its replies.
 *
 * Everything runs on the loop's thread. Handlers and the disconnect callback are called from the
 * loop, never from inside a LineServer function. They may call any function and may destroy the
 * server. Nothing is called after the server has been destroyed.
 *
 * @code
 * LineServer server(loop, { { "status", [&](LineServer::ClientId client, LineServer::Args)
 *                             { server.reply(client, line::Kind::ok, "state=RUNNING"); } } });
 * if (Err::ok == server.bind("/run/vpn/control.sock", 0600) && Err::ok == server.listen()) { ... }
 * @endcode
 */
class LineServer
{
public:
	using ClientId = std::uint64_t; /**< Never reused. */
	/** Fields of the command line. The first one is the command. Valid during the call only. */
	using Args = std::span<const std::string_view>;
	using Handler = std::function<void(ClientId, Args)>;
	using Commands = std::map<std::string, Handler, std::less<>>;

	static constexpr std::size_t MAX_CLIENTS = 64; /**< Further clients are disconnected at once. */
	static constexpr std::size_t MAX_QUEUED = std::size_t{ 1 } << 20;

	/**
	 * @brief Creates a server without a socket. Makes the process ignore SIGPIPE, as libuv needs.
	 *        Throws std::runtime_error when libuv fails.
	 * @param loop Loop to run on.
	 * @param commands Handler of each command.
	 * @param on_disconnect Called once for each client that has gone, unless it's empty. A pending
	 *        command of that client needs no reply any more.
	 */
	LineServer(EventLoop& loop, Commands commands,
	           std::function<void(ClientId)> on_disconnect = {});

	/**
	 * @brief Creates the socket file. Clients are served after listen(), which needs no privileges.
	 *        Creates the parent folder (0755) if it's missing, and replaces a socket file that a
	 *        crashed run left behind.
	 * @param path Socket path.
	 * @param mode Permissions of the socket file, e.g. 0600.
	 * @return Err::ok, Err::invalid when the path is too long or the server already has a socket,
	 *         Err::busy when another program answers on the socket or the path isn't a socket, or
	 *         Err::io. After a failure it can be called again.
	 */
	Err bind(const std::string& path, mode_t mode);

	/**
	 * @brief Starts accepting clients.
	 * @return Err::ok, Err::invalid without a successful bind() or when already listening, or
	 *         Err::io, after which bind() must be called again.
	 */
	Err listen();

	/**
	 * @brief Answers a client's pending command, e.g. with "OK state=RUNNING" or "ERR busy".
	 * @param client Client that sent the command.
	 * @param kind Kind::ok or Kind::err.
	 * @param text Rest of the line. If an OK line gets too long, the client receives
	 *        "ERR reply_too_long" instead.
	 * @return False when there's nothing to answer: the client has gone or has no pending command.
	 */
	bool reply(ClientId client, line::Kind kind, std::string_view text = {});

	/**
	 * @brief Answers a client's pending command with a list: "OK count=<n>", then the ROW lines.
	 * @param client Client that sent the command.
	 * @param rows Text of each ROW line. If one gets too long, the client receives
	 *        "ERR reply_too_long" instead of the list.
	 * @return As reply().
	 */
	bool reply_rows(ClientId client, std::span<const std::string> rows);

	/**
	 * @brief Makes a client receive events from now on. Does nothing when it has gone.
	 * @param client Client to subscribe.
	 */
	void subscribe(ClientId client);

	/**
	 * @brief Sends "EVENT <text>" to every subscribed client.
	 * @param text Rest of the line. Cut when the line gets too long.
	 */
	void broadcast(std::string_view text);

	/**
	 * @brief Disconnects a client after sending what's queued for it, for at most 5 seconds. Drops
	 *        its other commands. Does nothing when it has gone.
	 * @param client Client to disconnect.
	 */
	void disconnect(ClientId client);

private:
	struct Client;
	struct State;

	// Both free their object in libuv's close callback, so it stays valid until the running
	// callback has returned, even if that callback destroys the server.
	struct ClientCloser
	{
		void operator()(Client* client) const noexcept;
	};

	struct StateCloser
	{
		void operator()(State* state) const noexcept;
	};

	std::unique_ptr<State, StateCloser> state_;
};

} // namespace vpn::loop

#endif // VPN_LOOP_LINE_SERVER_HPP
