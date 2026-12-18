#include "vpn/loop/line_server.hpp"

#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <new>
#include <optional>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace vpn::loop
{

namespace
{

constexpr int BACKLOG = 16;
constexpr std::uint64_t ACCEPT_RETRY_MS = 100;
constexpr std::uint64_t LEAVE_TIMEOUT_MS = 5000; // for reading what's still queued

/** A write in progress. libuv calls back even when the client is gone, so it owns its data. */
struct WriteRequest
{
	uv_write_t request{};
	std::string data;
};

/** Err::ok when nothing is at the address, or only the socket file of a program that has ended. */
Err remove_stale_socket(const sockaddr_un& address)
{
	struct stat info = {};

	if (0 != ::lstat(address.sun_path, &info))
	{
		return (ENOENT == errno) ? Err::ok : Err::io;
	}
	if (!S_ISSOCK(info.st_mode))
	{
		return Err::busy;
	}
	const UniqueFd probe(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));

	if (!probe)
	{
		return Err::io;
	}
	if (0 == ::connect(probe.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) ||
	    ECONNREFUSED != errno)
	{
		return Err::busy;
	}
	return (0 == ::unlink(address.sun_path)) ? Err::ok : Err::io;
}

std::string build_list(std::span<const std::string> rows)
{
	std::string out = "OK count=" + std::to_string(rows.size()) + "\n";

	for (const std::string& row : rows)
	{
		const std::optional<std::string> text = line::format(line::Kind::row, row);

		if (!text)
		{
			return {};
		}
		out += *text;
	}
	return out;
}

} // namespace

struct LineServer::Client
{
	uv_pipe_t pipe{};
	State* server = nullptr;
	ClientId id = 0;
	line::Reader reader;
	std::uint64_t leave_deadline = 0; // loop time, set with `leaving`
	bool awaiting = false;            // its last command has no reply yet
	bool subscribed = false;
	bool input_ended = false;         // sends no more commands, but may still read the replies
	bool leaving = false;             // runs no more commands and gets no more data
	bool broken = false;              // what's still queued can't be sent
	bool reported = false;            // on_disconnect was called

	uv_stream_t* stream() noexcept
	{
		return reinterpret_cast<uv_stream_t*>(&pipe);
	}

	/** False as well once the server has been destroyed, e.g. by the handler that just returned. */
	bool is_open() const noexcept
	{
		return !leaving && 0 == uv_is_closing(reinterpret_cast<const uv_handle_t*>(&pipe));
	}

	std::size_t queued() const noexcept
	{
		return uv_stream_get_write_queue_size(reinterpret_cast<const uv_stream_t*>(&pipe));
	}

	/** True when a leaving client can be closed. */
	bool is_finished() const noexcept
	{
		return broken || 0 == queued() || uv_now(pipe.loop) >= leave_deadline;
	}

	/** Starts the disconnect, which State::sweep() completes. */
	void leave(bool is_broken) noexcept;

	void start_reading() noexcept;
	void on_read(ssize_t size) noexcept;
	void on_written(int status) noexcept;

	/** Queues data. Disconnects a client that can't receive it, so no reply is lost unnoticed. */
	void send(std::string data);

	/** Runs a function that sends to this client, and disconnects the client if memory runs out. */
	template <class Function>
	void guard(const Function& function) noexcept
	{
		try
		{
			function();
		}
		catch (const std::bad_alloc&)
		{
			leave(true);
		}
	}
};

struct LineServer::State
{
	uv_timer_t timer{}; // calls sweep(), and its close callback frees the State
	Commands commands;
	std::function<void(ClientId)> on_disconnect;
	std::map<ClientId, std::unique_ptr<Client, ClientCloser>> clients;
	ClientId next_id = 1;
	bool accept_waiting = false; // a connection couldn't be accepted yet

	std::string path; // of the socket file, empty when there is none
	struct stat file = {};
	UniqueFd socket; // bound, not listening yet
	HandlePtr<uv_pipe_t> listener;

	/** Makes the loop call sweep() after a delay, or earlier if that's already planned. */
	void wake(std::uint64_t delay_ms = 0) noexcept;

	/** Reports and removes clients that have gone, and runs commands that waited for a reply. */
	void sweep() noexcept;

	/** Runs a client's complete lines until one has to wait for its reply or a full queue. */
	void process(Client& client) noexcept;

	void run_command(Client& client, std::string_view text);

	void accept() noexcept;

	Client& add_client();

	/** The client, or nullptr when it has gone. */
	Client* find(ClientId id) noexcept;

	/** The client, or nullptr when it has no pending command. */
	Client* find_awaiting(ClientId id) noexcept;

	/** Closes the listening socket and deletes its file. */
	void close_socket() noexcept;
};

void LineServer::Client::leave(bool is_broken) noexcept
{
	if (!leaving)
	{
		leaving = true;
		leave_deadline = uv_now(pipe.loop) + LEAVE_TIMEOUT_MS;
	}
	broken = broken || is_broken;
	awaiting = false;
	uv_read_stop(stream());
	server->wake();
}

void LineServer::Client::start_reading() noexcept
{
	const int result = uv_read_start(
	    stream(),
	    [](uv_handle_t* handle, std::size_t /*suggested*/, uv_buf_t* buffer) noexcept
	    {
		    const std::span<char> space = static_cast<Client*>(handle->data)->reader.space();

		    *buffer = uv_buf_init(space.data(), static_cast<unsigned>(space.size()));
	    },
	    [](uv_stream_t* source, ssize_t size, const uv_buf_t* /*buffer*/) noexcept
	    { static_cast<Client*>(source->data)->on_read(size); });

	if (0 != result && UV_EALREADY != result)
	{
		leave(true);
	}
}

void LineServer::Client::on_read(ssize_t size) noexcept
{
	if (0 < size)
	{
		reader.commit(static_cast<std::size_t>(size));
		server->process(*this);
	}
	else if (UV_ENOBUFS == size)
	{
		uv_read_stop(stream()); // full of waiting commands. process() reads again later
	}
	else if (UV_EOF == size)
	{
		input_ended = true;
		server->process(*this);
	}
	else if (0 > size)
	{
		leave(true);
	}
}

void LineServer::Client::on_written(int status) noexcept
{
	if (0 != status)
	{
		leave(true);
	}
	else
	{
		server->wake(); // to close a leaving client, or to run commands that waited for the queue
	}
}

void LineServer::Client::send(std::string data)
{
	if (MAX_QUEUED < queued())
	{
		leave(true);
		return;
	}
	auto write = std::make_unique<WriteRequest>();

	write->data = std::move(data);
	write->request.data = write.get();
	const uv_buf_t buffer =
	    uv_buf_init(write->data.data(), static_cast<unsigned>(write->data.size()));
	WriteRequest* const pending = write.release(); // the callback owns it, unless uv_write fails
	const int result = uv_write(
	    &pending->request, stream(), &buffer, 1,
	    [](uv_write_t* request, int status) noexcept
	    {
		    const std::unique_ptr<WriteRequest> owner(static_cast<WriteRequest*>(request->data));

		    if (0 == uv_is_closing(reinterpret_cast<uv_handle_t*>(request->handle)))
		    {
			    static_cast<Client*>(request->handle->data)->on_written(status);
		    }
	    });

	if (0 != result)
	{
		write.reset(pending);
		leave(true);
	}
}

void LineServer::State::wake(std::uint64_t delay_ms) noexcept
{
	const auto* handle = reinterpret_cast<const uv_handle_t*>(&timer);

	if (0 == uv_is_active(handle) || delay_ms < uv_timer_get_due_in(&timer))
	{
		// Fails only when the server has been destroyed, and then there's nothing left to do.
		(void)uv_timer_start(
		    &timer, [](uv_timer_t* due) noexcept { static_cast<State*>(due->data)->sweep(); },
		    delay_ms, 0);
	}
}

void LineServer::State::sweep() noexcept
{
	// on_disconnect and the handlers may disconnect clients or destroy the server, which empties
	// the map. Looking up the next id is safe in every case.
	for (auto next = clients.begin(); clients.end() != next;)
	{
		const ClientId id = next->first;
		Client& client = *next->second;

		process(client);
		// The client isn't listed any more if a handler has just destroyed the server.
		if (client.leaving && !client.reported && clients.contains(id))
		{
			client.reported = true;
			if (on_disconnect)
			{
				on_disconnect(id);
			}
		}
		if (client.leaving && client.is_finished())
		{
			clients.erase(id);
		}
		else if (client.leaving)
		{
			wake(client.leave_deadline - uv_now(timer.loop));
		}
		next = clients.upper_bound(id);
	}
	if (accept_waiting)
	{
		accept();
	}
}

void LineServer::State::process(Client& client) noexcept
{
	client.guard(
	    [&]
	    {
		    while (client.is_open() && !client.awaiting && MAX_QUEUED >= client.queued())
		    {
			    std::string_view text;
			    const Err err = client.reader.next(text);

			    if (Err::again == err && client.input_ended)
			    {
				    client.leave(false);
				    return;
			    }
			    if (Err::again == err)
			    {
				    client.start_reading();
				    return;
			    }
			    if (Err::ok != err)
			    {
				    client.send("ERR line_too_long\n");
				    client.leave(false);
				    return;
			    }
			    run_command(client, text);
		    }
	    });
}

void LineServer::State::run_command(Client& client, std::string_view text)
{
	const std::vector<std::string_view> args = line::split(text);
	const auto command = args.empty() ? commands.end() : commands.find(args.front());

	if (commands.end() == command)
	{
		client.send("ERR bad_command\n");
		return;
	}
	client.awaiting = true;
	command->second(client.id, args);
}

LineServer::Client& LineServer::State::add_client()
{
	auto client = std::make_unique<Client>();

	if (0 != uv_pipe_init(timer.loop, &client->pipe, 0))
	{
		throw std::bad_alloc();
	}
	client->pipe.data = client.get();
	client->server = this;
	client->id = next_id++;
	const ClientId id = client->id;
	std::unique_ptr<Client, ClientCloser> owner(client.release());

	return *clients.emplace(id, std::move(owner)).first->second;
}

void LineServer::State::accept() noexcept
{
	try
	{
		Client& client = add_client();

		accept_waiting = false;
		if (0 != uv_accept(reinterpret_cast<uv_stream_t*>(listener.get()), client.stream()) ||
		    MAX_CLIENTS < clients.size())
		{
			clients.erase(client.id);
			return;
		}
		process(client);
	}
	catch (const std::bad_alloc&)
	{
		// libuv reports no further connection until this one has been accepted.
		accept_waiting = true;
		wake(ACCEPT_RETRY_MS);
	}
}

LineServer::Client* LineServer::State::find(ClientId id) noexcept
{
	const auto found = clients.find(id);

	return (clients.end() != found && found->second->is_open()) ? found->second.get() : nullptr;
}

LineServer::Client* LineServer::State::find_awaiting(ClientId id) noexcept
{
	Client* const client = find(id);

	return (nullptr != client && client->awaiting) ? client : nullptr;
}

void LineServer::State::close_socket() noexcept
{
	struct stat now = {};

	// Deleted before the socket is closed, so it never looks stale to another program.
	if (!path.empty() && 0 == ::lstat(path.c_str(), &now) && file.st_dev == now.st_dev &&
	    file.st_ino == now.st_ino)
	{
		::unlink(path.c_str());
	}
	path.clear();
	socket.reset();
	listener.reset();
	accept_waiting = false;
}

void LineServer::ClientCloser::operator()(Client* client) const noexcept
{
	uv_close(reinterpret_cast<uv_handle_t*>(&client->pipe),
	         [](uv_handle_t* closed) noexcept
	         { const std::unique_ptr<Client> owner(static_cast<Client*>(closed->data)); });
}

void LineServer::StateCloser::operator()(State* state) const noexcept
{
	state->close_socket();
	state->clients.clear();
	uv_close(reinterpret_cast<uv_handle_t*>(&state->timer),
	         [](uv_handle_t* closed) noexcept
	         { const std::unique_ptr<State> owner(static_cast<State*>(closed->data)); });
}

LineServer::LineServer(EventLoop& loop, Commands commands,
                       std::function<void(ClientId)> on_disconnect)
{
	auto state = std::make_unique<State>();

	if (0 != uv_timer_init(loop.get(), &state->timer))
	{
		throw std::runtime_error("uv_timer_init failed");
	}
	state->timer.data = state.get();
	state->commands = std::move(commands);
	state->on_disconnect = std::move(on_disconnect);
	state_.reset(state.release());
}

Err LineServer::bind(const std::string& path, mode_t mode)
{
	sockaddr_un address = {};
	std::error_code error;

	if (!state_->path.empty() || path.empty() || sizeof(address.sun_path) <= path.size())
	{
		return Err::invalid;
	}
	address.sun_family = AF_UNIX;
	std::ranges::copy(path, address.sun_path);
	const std::string folder = std::filesystem::path(path).parent_path();

	if (!folder.empty() && 0 != ::mkdir(folder.c_str(), 0755) && EEXIST != errno)
	{
		return Err::io;
	}
	const Err stale = remove_stale_socket(address);

	if (Err::ok != stale)
	{
		return stale;
	}
	UniqueFd socket(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));

	// The socket's mode limits the file's mode from the start. chmod adds what the umask removed.
	if (!socket || 0 != ::fchmod(socket.get(), mode) ||
	    0 != ::bind(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)))
	{
		return Err::io;
	}
	// Listening already, so another program sees that this socket isn't stale.
	if (0 != ::chmod(path.c_str(), mode) || 0 != ::lstat(path.c_str(), &state_->file) ||
	    0 != ::listen(socket.get(), BACKLOG))
	{
		::unlink(path.c_str());
		return Err::io;
	}
	state_->path = path;
	state_->socket = std::move(socket);
	return Err::ok;
}

Err LineServer::listen()
{
	State& state = *state_;

	if (!state.socket)
	{
		return Err::invalid;
	}
	state.listener = make_handle<uv_pipe_t>([&](uv_pipe_t* pipe)
	                                        { return uv_pipe_init(state.timer.loop, pipe, 0); });
	if (nullptr == state.listener ||
	    0 != uv_pipe_open(state.listener.get(), state.socket.get()))
	{
		state.close_socket();
		return Err::io;
	}
	(void)state.socket.release(); // the listener owns it now
	state.listener->data = &state;
	if (0 != uv_listen(reinterpret_cast<uv_stream_t*>(state.listener.get()), BACKLOG,
	                   [](uv_stream_t* listener, int status) noexcept
	                   {
		                   if (0 == status)
		                   {
			                   static_cast<State*>(listener->data)->accept();
		                   }
	                   }))
	{
		state.close_socket();
		return Err::io;
	}
	return Err::ok;
}

bool LineServer::reply(ClientId client, line::Kind kind, std::string_view text)
{
	Client* const target = state_->find_awaiting(client);

	if (nullptr == target)
	{
		return false;
	}
	target->awaiting = false;
	target->guard([&]
	              { target->send(line::format(kind, text).value_or("ERR reply_too_long\n")); });
	state_->wake(); // the client's next commands
	return true;
}

bool LineServer::reply_rows(ClientId client, std::span<const std::string> rows)
{
	Client* const target = state_->find_awaiting(client);

	if (nullptr == target)
	{
		return false;
	}
	target->awaiting = false;
	target->guard(
	    [&]
	    {
		    std::string list = build_list(rows);

		    target->send(list.empty() ? "ERR reply_too_long\n" : std::move(list));
	    });
	state_->wake();
	return true;
}

void LineServer::subscribe(ClientId client)
{
	if (Client* const target = state_->find(client); nullptr != target)
	{
		target->subscribed = true;
	}
}

void LineServer::broadcast(std::string_view text)
{
	for (const auto& entry : state_->clients)
	{
		// A plain reference, not a structured binding: clang-tidy 18's analyzer takes a captured
		// structured binding for an uninitialized pointer.
		Client& client = *entry.second;

		if (client.subscribed && client.is_open())
		{
			client.guard([&client, text]
			             { client.send(line::format(line::Kind::event, text).value()); });
		}
	}
}

void LineServer::disconnect(ClientId client)
{
	if (Client* const target = state_->find(client); nullptr != target)
	{
		target->leave(false);
	}
}

} // namespace vpn::loop
