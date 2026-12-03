#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/loop/line_server.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <new>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>

using namespace vpn;
using loop::LineServer;

namespace
{

/** How many more allocations of at least a client's size fail. */
std::atomic<int> failing_allocations{ 0 };

} // namespace

// Replaced to simulate running out of memory. They pass everything on to the aligned versions.
constexpr std::align_val_t ALIGNMENT{ __STDCPP_DEFAULT_NEW_ALIGNMENT__ };

[[gnu::noinline]] void* operator new(std::size_t size)
{
	if (sizeof(line::Reader) <= size && 0 < failing_allocations)
	{
		--failing_allocations;
		throw std::bad_alloc();
	}
	return ::operator new(size, ALIGNMENT);
}

[[gnu::noinline]] void operator delete(void* memory) noexcept
{
	::operator delete(memory, ALIGNMENT);
}

[[gnu::noinline]] void operator delete(void* memory, std::size_t /*size*/) noexcept
{
	::operator delete(memory, ALIGNMENT);
}

namespace
{

/** Opens a blocking socket, bound or connected to the path by `attach`. */
template <class Attach>
UniqueFd open_socket(const std::string& path, Attach attach)
{
	sockaddr_un address = {};
	UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));

	address.sun_family = AF_UNIX;
	std::ranges::copy(path, address.sun_path);
	if (0 != attach(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)))
	{
		fd.reset();
	}
	return fd;
}

class TestClient
{
public:
	explicit TestClient(const std::string& path) : fd_(open_socket(path, ::connect))
	{
		const timeval timeout = { 10, 0 };

		ASSERT_TRUE(static_cast<bool>(fd_));
		::setsockopt(fd_.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	}

	void send(std::string_view text) const
	{
		ASSERT_EQ(text.size(), ::send(fd_.get(), text.data(), text.size(), MSG_NOSIGNAL));
	}

	/** True when the server has closed the connection, even if there's still data to read. */
	bool is_hung_up() const
	{
		pollfd state = { fd_.get(), 0, 0 };

		return 1 == ::poll(&state, 1, 0) && 0 != (state.revents & POLLHUP);
	}

	void finish_sending() const
	{
		::shutdown(fd_.get(), SHUT_WR);
	}

	/** Next line without its '\n'. "(closed)" after the last one, "(timeout)" when none arrives. */
	std::string read()
	{
		std::string_view text;

		while (Err::again == reader_.next(text))
		{
			const std::span<char> space = reader_.space();
			const ssize_t size = ::recv(fd_.get(), space.data(), space.size(), 0);

			if (0 > size && EINTR == errno)
			{
				continue;
			}
			if (0 >= size)
			{
				return (0 == size || ECONNRESET == errno) ? "(closed)" : "(timeout)";
			}
			reader_.commit(static_cast<std::size_t>(size));
		}
		return std::string(text);
	}

	std::string ask(std::string_view text)
	{
		send(text);
		return read();
	}

private:
	UniqueFd fd_;
	line::Reader reader_;
};

/** A server with test commands, running its loop in a thread. */
class Fixture
{
public:
	Fixture()
	{
		server_.emplace(loop_, commands(),
		                [this](LineServer::ClientId client)
		                {
			                ++disconnects;
			                EXPECT_TRUE(!server_->reply(client, line::Kind::ok));
			                if (destroy_on_disconnect)
			                {
				                server_.reset();
			                }
		                });
		timer_.emplace(loop_, [this] { server_->reply(waiting_, line::Kind::ok, "later"); });
		stop_ = loop::make_handle<uv_async_t>(
		    [this](uv_async_t* handle)
		    {
			    return uv_async_init(loop_.get(), handle, [](uv_async_t* async) noexcept
			                         { static_cast<Fixture*>(async->data)->release(); });
		    });
		stop_->data = this;
		ASSERT_EQ(Err::ok, server_->bind(path, 0600));
		ASSERT_EQ(Err::ok, server_->listen());
		thread_ = std::thread([this] { loop_.run(); });
	}

	~Fixture()
	{
		stop();
	}

	Fixture(const Fixture&) = delete;
	Fixture& operator=(const Fixture&) = delete;

	/** Destroys the server on the loop's thread and waits for the thread. */
	void stop()
	{
		if (thread_.joinable())
		{
			uv_async_send(stop_.get());
			thread_.join();
		}
	}

private:
	const test::TempDir dir_;

public:
	const std::string path = dir_.file("run/ctl.sock");
	std::atomic<int> disconnects{ 0 };
	std::atomic<bool> destroy_on_disconnect{ false };

private:
	void release() noexcept
	{
		server_.reset();
		timer_.reset();
		stop_.reset();
	}

	LineServer::Commands commands()
	{
		using Id = LineServer::ClientId;
		using Args = LineServer::Args;
		using line::Kind;

		return {
			{ "echo",
			  [this](Id client, Args args)
			  {
				  server_->reply(client, Kind::ok, 1 < args.size() ? args[1] : "");
				  EXPECT_TRUE(!server_->reply(client, Kind::ok)); // only one reply per command
			  } },
			{ "rows",
			  [this](Id client, Args)
			  { server_->reply_rows(client, std::vector<std::string>{ "a=1", "b=2" }); } },
			{ "long_row",
			  [this](Id client, Args)
			  { server_->reply_rows(client, std::vector{ std::string(2000, 'x') }); } },
			{ "long_reply", [this](Id client, Args)
			  { server_->reply(client, Kind::ok, std::string(2000, 'x')); } },
			{ "big_list", [this](Id client, Args)
			  { server_->reply_rows(client, std::vector(1000, std::string(1000, 'x'))); } },
			{ "later",
			  [this](Id client, Args)
			  {
				  waiting_ = client;
				  timer_->start(50);
			  } },
			{ "subscribe",
			  [this](Id client, Args)
			  {
				  server_->subscribe(client);
				  server_->reply(client, Kind::ok);
			  } },
			{ "broadcast",
			  [this](Id client, Args args)
			  {
				  server_->broadcast(args[1]);
				  server_->reply(client, Kind::ok);
			  } },
			{ "flood",
			  [this](Id client, Args)
			  {
				  for (int i = 0; 3000 > i; ++i)
				  {
					  server_->broadcast(std::string(1000, 'x'));
				  }
				  server_->reply(client, Kind::ok);
			  } },
			{ "quit", [this](Id client, Args) { server_->disconnect(client); } },
			{ "destroy", [this](Id, Args) { server_.reset(); } },
			{ "quit_and_destroy",
			  [this](Id client, Args)
			  {
				  server_->disconnect(client);
				  server_.reset();
			  } },
			{ "no_memory", [](Id, Args) { throw std::bad_alloc(); } },
		};
	}

	loop::EventLoop loop_;
	std::optional<LineServer> server_;
	std::optional<loop::Timer> timer_;
	loop::HandlePtr<uv_async_t> stop_;
	LineServer::ClientId waiting_ = 0;
	std::thread thread_;
};

bool exists(const std::string& path)
{
	return 0 == ::access(path.c_str(), F_OK);
}

/** Waits up to 10 seconds. */
template <class Condition>
bool eventually(Condition condition)
{
	for (int i = 0; 1000 > i && !condition(); ++i)
	{
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
	return condition();
}

} // namespace

TEST(commands_are_dispatched)
{
	Fixture fixture;
	struct stat info = {};
	TestClient client(fixture.path);

	ASSERT_EQ(0, ::stat(fixture.path.c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U);
	client.send("echo hi\nnope\n\n   \necho\n");
	ASSERT_EQ(std::string("OK hi"), client.read());
	ASSERT_EQ(std::string("ERR bad_command"), client.read());
	ASSERT_EQ(std::string("ERR bad_command"), client.read());
	ASSERT_EQ(std::string("ERR bad_command"), client.read());
	ASSERT_EQ(std::string("OK"), client.read());
	fixture.stop();
	ASSERT_TRUE(!exists(fixture.path));
	ASSERT_EQ(std::string("(closed)"), client.read());
	ASSERT_EQ(0, fixture.disconnects.load()); // nothing is called after the destruction
}

TEST(deferred_replies_keep_the_order)
{
	Fixture fixture;
	TestClient client(fixture.path);

	client.send("later\necho 1\nlater\necho 2\n");
	ASSERT_EQ(std::string("OK later"), client.read());
	ASSERT_EQ(std::string("OK 1"), client.read());
	ASSERT_EQ(std::string("OK later"), client.read());
	ASSERT_EQ(std::string("OK 2"), client.read());
}

TEST(more_commands_than_the_buffer_holds_wait_for_a_deferred_reply)
{
	constexpr int COUNT = 2000; // 14 kB
	Fixture fixture;
	TestClient client(fixture.path);
	std::string commands = "later\n";

	for (int i = 0; COUNT > i; ++i)
	{
		commands += "echo x\n";
	}
	client.send(commands);
	ASSERT_EQ(std::string("OK later"), client.read());
	for (int i = 0; COUNT > i; ++i)
	{
		ASSERT_EQ(std::string("OK x"), client.read());
	}
}

TEST(row_lists)
{
	Fixture fixture;
	TestClient client(fixture.path);

	client.send("rows\necho done\n");
	ASSERT_EQ(std::string("OK count=2"), client.read());
	ASSERT_EQ(std::string("ROW a=1"), client.read());
	ASSERT_EQ(std::string("ROW b=2"), client.read());
	ASSERT_EQ(std::string("OK done"), client.read());
}

TEST(a_reply_that_is_too_long_becomes_an_error)
{
	Fixture fixture;
	TestClient client(fixture.path);

	ASSERT_EQ(std::string("ERR reply_too_long"), client.ask("long_reply\n"));
	ASSERT_EQ(std::string("ERR reply_too_long"), client.ask("long_row\n"));
	ASSERT_EQ(std::string("OK x"), client.ask("echo x\n"));
}

TEST(events_go_to_subscribed_clients)
{
	Fixture fixture;

	{
		TestClient a(fixture.path);
		TestClient b(fixture.path);
		TestClient c(fixture.path);

		ASSERT_EQ(std::string("OK"), a.ask("subscribe\n"));
		c.send("later\n");
		ASSERT_EQ(std::string("OK"), b.ask("broadcast hello\n"));
		ASSERT_EQ(std::string("EVENT hello"), a.read());
		ASSERT_EQ(std::string("OK b"), b.ask("echo b\n"));
		ASSERT_EQ(std::string("OK later"), c.read());
	}
	ASSERT_TRUE(eventually([&] { return 3 == fixture.disconnects; }));
}

TEST(lines_are_limited_to_1024_bytes)
{
	Fixture fixture;
	TestClient client(fixture.path);

	ASSERT_EQ(std::string("ERR bad_command"), client.ask(std::string(1023, 'a') + "\n"));
	ASSERT_EQ(std::string("ERR line_too_long"), client.ask(std::string(1024, 'a') + "\n"));
	ASSERT_EQ(std::string("(closed)"), client.read());
	ASSERT_TRUE(eventually([&] { return 1 == fixture.disconnects; }));
}

TEST(quit_closes_only_that_connection)
{
	Fixture fixture;
	TestClient a(fixture.path);
	TestClient b(fixture.path);

	ASSERT_EQ(std::string("(closed)"), a.ask("quit\necho never\n"));
	ASSERT_EQ(std::string("OK still"), b.ask("echo still\n"));
}

TEST(queued_data_is_sent_before_a_disconnect)
{
	Fixture fixture;
	TestClient a(fixture.path);
	TestClient b(fixture.path);

	// 1 MB does not fit into the socket's buffer, so most of it is still queued at the disconnect.
	a.send("big_list\nquit\n");
	b.send("big_list\n");
	b.finish_sending();
	ASSERT_TRUE(eventually([&] { return 2 == fixture.disconnects; }));
	for (TestClient* client : { &a, &b })
	{
		ASSERT_EQ(std::string("OK count=1000"), client->read());
		for (int i = 0; 1000 > i; ++i)
		{
			ASSERT_EQ(1004, client->read().size());
		}
		ASSERT_EQ(std::string("(closed)"), client->read());
	}
}

TEST(replies_are_sent_after_the_client_stopped_sending)
{
	Fixture fixture;
	TestClient client(fixture.path);

	client.send("later\necho x\n");
	client.finish_sending();
	ASSERT_EQ(std::string("OK later"), client.read());
	ASSERT_EQ(std::string("OK x"), client.read());
	ASSERT_EQ(std::string("(closed)"), client.read());
	ASSERT_TRUE(eventually([&] { return 1 == fixture.disconnects; }));
}

TEST(commands_wait_while_the_queue_is_full)
{
	Fixture fixture;
	TestClient client(fixture.path);

	client.send("big_list\nbig_list\nbig_list\necho x\n");
	for (int list = 0; 3 > list; ++list)
	{
		ASSERT_EQ(std::string("OK count=1000"), client.read());
		for (int i = 0; 1000 > i; ++i)
		{
			ASSERT_EQ(1004, client.read().size());
		}
	}
	ASSERT_EQ(std::string("OK x"), client.read());
}

TEST(a_leaving_client_has_limited_time_to_read)
{
	Fixture fixture;
	TestClient client(fixture.path);

	client.send("big_list\nquit\n");
	ASSERT_TRUE(eventually([&] { return 1 == fixture.disconnects; }));
	ASSERT_TRUE(!client.is_hung_up());
	ASSERT_TRUE(eventually([&] { return client.is_hung_up(); }));
}

TEST(a_client_that_never_reads_is_disconnected)
{
	Fixture fixture;
	TestClient stuck(fixture.path);
	TestClient client(fixture.path);

	ASSERT_EQ(std::string("OK"), stuck.ask("subscribe\n"));
	ASSERT_EQ(std::string("OK"), client.ask("flood\n"));
	ASSERT_TRUE(eventually([&] { return 1 == fixture.disconnects; }));
	ASSERT_EQ(std::string("OK x"), client.ask("echo x\n"));
}

TEST(clients_over_the_limit_are_disconnected)
{
	Fixture fixture;
	std::vector<std::unique_ptr<TestClient>> clients;

	for (std::size_t i = 0; LineServer::MAX_CLIENTS > i; ++i)
	{
		clients.push_back(std::make_unique<TestClient>(fixture.path));
		ASSERT_EQ(std::string("OK x"), clients.back()->ask("echo x\n"));
	}
	ASSERT_EQ(std::string("(closed)"), TestClient(fixture.path).read());
	clients.pop_back();
	ASSERT_TRUE(eventually([&] { return 1 == fixture.disconnects; }));
	ASSERT_EQ(std::string("OK x"), TestClient(fixture.path).ask("echo x\n"));
}

TEST(the_server_survives_running_out_of_memory)
{
	Fixture fixture;

	failing_allocations = 2;
	TestClient first(fixture.path);
	TestClient second(fixture.path);
	ASSERT_EQ(std::string("OK 1"), first.ask("echo 1\n"));
	ASSERT_EQ(std::string("OK 2"), second.ask("echo 2\n"));
	ASSERT_EQ(0, failing_allocations.load());
	ASSERT_EQ(std::string("(closed)"), first.ask("no_memory\n"));
	ASSERT_EQ(std::string("OK 2"), second.ask("echo 2\n"));
}

TEST(a_handler_can_destroy_the_server)
{
	Fixture fixture;
	TestClient a(fixture.path);
	TestClient b(fixture.path);

	ASSERT_EQ(std::string("OK x"), b.ask("echo x\n"));
	b.send("big_list\n"); // leaves a write pending
	ASSERT_EQ(std::string("OK count=1000"), b.read());
	ASSERT_EQ(std::string("(closed)"), a.ask("destroy\necho never\n"));
	ASSERT_TRUE(!exists(fixture.path));
}

TEST(nothing_is_called_after_a_handler_destroyed_the_server)
{
	Fixture fixture;
	TestClient client(fixture.path);

	ASSERT_EQ(std::string("OK later"), client.ask("later\nquit_and_destroy\n"));
	ASSERT_EQ(std::string("(closed)"), client.read());
	fixture.stop();
	ASSERT_EQ(0, fixture.disconnects.load());
}

TEST(the_disconnect_callback_can_destroy_the_server)
{
	Fixture fixture;
	TestClient a(fixture.path);
	TestClient b(fixture.path);

	ASSERT_EQ(std::string("OK x"), b.ask("echo x\n"));
	fixture.destroy_on_disconnect = true;
	ASSERT_EQ(std::string("(closed)"), a.ask("quit\n"));
	ASSERT_EQ(std::string("(closed)"), b.read());
	fixture.stop();
	ASSERT_EQ(1, fixture.disconnects.load());
}

TEST(bind_replaces_only_stale_sockets)
{
	const test::TempDir dir;
	loop::EventLoop loop;
	LineServer server(loop, {});
	struct stat info = {};

	test::write_text(dir.file("file"), "not a socket");
	ASSERT_EQ(Err::busy, server.bind(dir.file("file"), 0600));
	ASSERT_EQ(std::string("not a socket"), test::read_text(dir.file("file")));
	ASSERT_EQ(Err::io, server.bind(dir.file("missing/folder/socket"), 0600));
	ASSERT_EQ(Err::invalid, server.bind(dir.file(std::string(200, 'x')), 0600));
	ASSERT_EQ(Err::invalid, server.listen());

	// The server can be used after all these failures.
	ASSERT_TRUE(static_cast<bool>(open_socket(dir.file("stale"), ::bind)));
	ASSERT_TRUE(exists(dir.file("stale")));
	ASSERT_EQ(Err::ok, server.bind(dir.file("stale"), 0666));
	ASSERT_EQ(0, ::stat(dir.file("stale").c_str(), &info));
	ASSERT_EQ(0666U, info.st_mode & 0777U); // the umask doesn't matter
	ASSERT_EQ(Err::invalid, server.bind(dir.file("second"), 0600));
	{
		LineServer second(loop, {});

		ASSERT_EQ(Err::busy, second.bind(dir.file("stale"), 0600)); // in use even before listen()
	}
	ASSERT_EQ(Err::ok, server.listen());
	ASSERT_EQ(Err::invalid, server.listen());
	ASSERT_TRUE(static_cast<bool>(open_socket(dir.file("stale"), ::connect)));
}

TEST(a_running_instance_keeps_its_socket)
{
	Fixture fixture;

	{
		loop::EventLoop loop;
		LineServer second(loop, {});

		ASSERT_EQ(Err::busy, second.bind(fixture.path, 0600));
	}
	ASSERT_EQ(std::string("OK x"), TestClient(fixture.path).ask("echo x\n"));
}

TEST(only_the_own_socket_file_is_deleted)
{
	const test::TempDir dir;
	loop::EventLoop loop;

	{
		LineServer server(loop, {});

		ASSERT_EQ(Err::ok, server.bind(dir.file("socket"), 0600));
		std::filesystem::remove(dir.file("socket"));
		test::write_text(dir.file("socket"), "someone else's");
	}
	ASSERT_TRUE(exists(dir.file("socket")));
}
