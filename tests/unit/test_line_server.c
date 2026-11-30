#include "test_main.h"
#include "test_util.h"
#include "vpn/error.h"
#include "vpn/line_server.h"

#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

typedef struct
{
	uv_loop_t loop;
	uv_async_t stop;
	uv_timer_t timer;
	line_server_t* srv;
	line_client_id_t deferred_client;
	int disconnects;
	pthread_t thread;
	char dir[64];
	char path[128];
} fixture_t;

static void cmd_echo(void* ctx, line_server_t* srv, line_client_id_t client, int argc, char** argv)
{
	char line[LINE_MAX_LEN];
	size_t pos = 2;
	int i = 0;

	(void)ctx;
	strcpy(line, "OK");
	for (i = 1; argc > i; ++i)
	{
		pos += (size_t)snprintf(line + pos, sizeof(line) - pos, " %s", argv[i]);
	}
	LINESRV_Reply(srv, client, line);
}

static void cmd_rows(void* ctx, line_server_t* srv, line_client_id_t client, int argc, char** argv)
{
	static const char* const rows[] = { "a=1", "b=2", "c=3" };

	(void)ctx;
	(void)argc;
	(void)argv;
	LINESRV_ReplyRows(srv, client, rows, 3);
}

static void on_timer(uv_timer_t* timer)
{
	fixture_t* f = timer->data;

	LINESRV_Reply(f->srv, f->deferred_client, "OK later");
}

static void cmd_later(void* ctx, line_server_t* srv, line_client_id_t client, int argc, char** argv)
{
	fixture_t* f = ctx;

	(void)srv;
	(void)argc;
	(void)argv;
	f->deferred_client = client;
	uv_timer_start(&f->timer, on_timer, 100, 0);
}

static void cmd_sub(void* ctx, line_server_t* srv, line_client_id_t client, int argc, char** argv)
{
	(void)ctx;
	(void)argc;
	(void)argv;
	LINESRV_Subscribe(srv, client);
	LINESRV_Reply(srv, client, "OK");
}

static void cmd_bcast(void* ctx, line_server_t* srv, line_client_id_t client, int argc, char** argv)
{
	char line[128];

	(void)ctx;
	snprintf(line, sizeof(line), "EVENT %s", 1 < argc ? argv[1] : "none");
	LINESRV_Broadcast(srv, line);
	LINESRV_Reply(srv, client, "OK");
}

static void cmd_quit(void* ctx, line_server_t* srv, line_client_id_t client, int argc, char** argv)
{
	(void)ctx;
	(void)argc;
	(void)argv;
	LINESRV_CloseClient(srv, client);
}

static void on_disconnect(void* ctx, line_server_t* srv, line_client_id_t client)
{
	fixture_t* f = ctx;

	(void)srv;
	(void)client;
	++f->disconnects;
}

static const line_command_t COMMANDS[] = {
	{ "echo", cmd_echo }, { "rows", cmd_rows }, { "later", cmd_later },
	{ "sub", cmd_sub },   { "bcast", cmd_bcast }, { "quit", cmd_quit },
};

static void on_stop(uv_async_t* handle)
{
	fixture_t* f = handle->data;

	LINESRV_Destroy(f->srv);
	uv_close((uv_handle_t*)&f->stop, NULL);
	uv_close((uv_handle_t*)&f->timer, NULL);
}

static void* loop_thread(void* p)
{
	fixture_t* f = p;

	uv_run(&f->loop, UV_RUN_DEFAULT);
	return NULL;
}

static int start(fixture_t* f)
{
	memset(f, 0, sizeof(*f));
	strcpy(f->dir, "/tmp/vpnls-XXXXXX");
	if (NULL == mkdtemp(f->dir))
	{
		return -1;
	}
	snprintf(f->path, sizeof(f->path), "%s/run/ctl.sock", f->dir);
	uv_loop_init(&f->loop);
	uv_async_init(&f->loop, &f->stop, on_stop);
	f->stop.data = f;
	uv_timer_init(&f->loop, &f->timer);
	f->timer.data = f;
	f->srv = LINESRV_Create(&f->loop, COMMANDS, sizeof(COMMANDS) / sizeof(COMMANDS[0]), f);
	LINESRV_SetDisconnectHandler(f->srv, on_disconnect);
	if (VPN_OK != LINESRV_Open(f->srv, f->path, 0600))
	{
		return -1;
	}
	return pthread_create(&f->thread, NULL, loop_thread, f);
}

static int stop(fixture_t* f)
{
	char sub[160];

	uv_async_send(&f->stop);
	pthread_join(f->thread, NULL);
	snprintf(sub, sizeof(sub), "%s/run", f->dir);
	rmdir(sub);
	rmdir(f->dir);
	return uv_loop_close(&f->loop);
}

static int connect_client(const char* path)
{
	struct sockaddr_un addr;
	struct timeval tv = { 5, 0 };
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strcpy(addr.sun_path, path);
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (0 != connect(fd, (struct sockaddr*)&addr, sizeof(addr)))
	{
		close(fd);
		return -1;
	}
	return fd;
}

static void send_text(int fd, const char* text)
{
	size_t len = strlen(text);

	while (0 < len)
	{
		ssize_t n = send(fd, text, len, MSG_NOSIGNAL);

		if (0 >= n)
		{
			return;
		}
		text += n;
		len -= (size_t)n;
	}
}

/* Reads one line without '\n'. Returns its length, -1 on EOF, -2 on timeout. */
static int read_line(int fd, char* out, size_t cap)
{
	size_t n = 0;

	for (;;)
	{
		char c = 0;
		ssize_t r = recv(fd, &c, 1, 0);

		if (0 == r)
		{
			return -1;
		}
		if (0 > r && EINTR == errno)
		{
			continue;
		}
		if (0 > r)
		{
			return (EAGAIN == errno || EWOULDBLOCK == errno) ? -2 : -1;
		}
		if ('\n' == c)
		{
			out[n] = '\0';
			return (int)n;
		}
		if (n + 1 < cap)
		{
			out[n++] = c;
		}
	}
}

TEST(command_table_dispatch)
{
	fixture_t f;
	char line[LINE_MAX_LEN + 8];
	struct stat st;
	int fd = -1;

	ASSERT_EQ_INT(0, start(&f));
	ASSERT_EQ_INT(0, stat(f.path, &st));
	ASSERT_TRUE(S_ISSOCK(st.st_mode));
	ASSERT_EQ_INT(0600, st.st_mode & 0777);
	fd = connect_client(f.path);
	ASSERT_TRUE(0 <= fd);
	send_text(fd, "echo hi there\nnope\n\n   \necho\n");
	ASSERT_TRUE(0 < read_line(fd, line, sizeof(line)));
	ASSERT_TRUE(0 == strcmp("OK hi there", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ERR bad_command", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ERR bad_command", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ERR bad_command", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK", line));
	close(fd);
	ASSERT_EQ_INT(0, stop(&f));
	ASSERT_TRUE(0 != access(f.path, F_OK));
}

TEST(reply_order_with_deferred_reply)
{
	fixture_t f;
	char line[256];
	int fd = -1;

	ASSERT_EQ_INT(0, start(&f));
	fd = connect_client(f.path);
	ASSERT_TRUE(0 <= fd);
	send_text(fd, "later\necho 1\necho 2\n");
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK later", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK 1", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK 2", line));
	close(fd);
	ASSERT_EQ_INT(0, stop(&f));
}

TEST(row_lists)
{
	fixture_t f;
	char line[256];
	int fd = -1;

	ASSERT_EQ_INT(0, start(&f));
	fd = connect_client(f.path);
	send_text(fd, "rows\necho done\n");
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK count=3", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ROW a=1", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ROW b=2", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ROW c=3", line));
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK done", line));
	close(fd);
	ASSERT_EQ_INT(0, stop(&f));
}

TEST(several_clients_and_broadcast)
{
	fixture_t f;
	char line[256];
	int a = -1;
	int b = -1;
	int c = -1;

	ASSERT_EQ_INT(0, start(&f));
	a = connect_client(f.path);
	b = connect_client(f.path);
	c = connect_client(f.path);
	send_text(a, "sub\n");
	read_line(a, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK", line));
	send_text(c, "later\n");
	send_text(b, "bcast hello\n");
	read_line(b, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK", line));
	read_line(a, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("EVENT hello", line));
	/* b isn't subscribed: its next line is the reply to its next command */
	send_text(b, "echo b\n");
	read_line(b, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK b", line));
	read_line(c, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK later", line));
	close(a);
	close(b);
	close(c);
	ASSERT_EQ_INT(0, stop(&f));
	ASSERT_EQ_INT(3, f.disconnects);
}

TEST(line_limit_1024)
{
	fixture_t f;
	char big[1100];
	char line[256];
	int fd = -1;

	ASSERT_EQ_INT(0, start(&f));
	fd = connect_client(f.path);
	memset(big, 'a', sizeof(big));
	big[1023] = '\n';
	big[1024] = '\0';
	send_text(fd, big);
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ERR bad_command", line));
	memset(big, 'a', sizeof(big));
	big[1024] = '\n';
	big[1025] = '\0';
	send_text(fd, big);
	read_line(fd, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("ERR line_too_long", line));
	ASSERT_EQ_INT(-1, read_line(fd, line, sizeof(line)));
	close(fd);
	ASSERT_EQ_INT(0, stop(&f));
	ASSERT_EQ_INT(1, f.disconnects);
}

TEST(quit_closes_only_that_connection)
{
	fixture_t f;
	char line[256];
	int a = -1;
	int b = -1;

	ASSERT_EQ_INT(0, start(&f));
	a = connect_client(f.path);
	b = connect_client(f.path);
	send_text(a, "quit\necho never\n");
	ASSERT_EQ_INT(-1, read_line(a, line, sizeof(line)));
	send_text(b, "echo still\n");
	read_line(b, line, sizeof(line));
	ASSERT_TRUE(0 == strcmp("OK still", line));
	close(a);
	close(b);
	ASSERT_EQ_INT(0, stop(&f));
}

TEST(stale_socket_replaced_and_non_socket_refused)
{
	fixture_t f;
	uv_loop_t loop;
	line_server_t* srv = NULL;
	char dir[] = "/tmp/vpnls-XXXXXX";
	char path[128];

	ASSERT_TRUE(NULL != mkdtemp(dir));
	snprintf(path, sizeof(path), "%s/file", dir);
	ASSERT_EQ_INT(0, TU_WriteFile(path, "not a socket", 0600));
	uv_loop_init(&loop);
	srv = LINESRV_Create(&loop, COMMANDS, 1, NULL);
	ASSERT_EQ_INT(VPN_EBUSY, LINESRV_Open(srv, path, 0600));
	LINESRV_Destroy(srv);
	uv_run(&loop, UV_RUN_DEFAULT);
	ASSERT_EQ_INT(0, uv_loop_close(&loop));
	unlink(path);
	rmdir(dir);

	/* a socket file left behind by a crashed run is removed and rebound */
	ASSERT_EQ_INT(0, start(&f));
	{
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);
		struct sockaddr_un addr;
		char stale[160];

		snprintf(stale, sizeof(stale), "%s/run/stale.sock", f.dir);
		memset(&addr, 0, sizeof(addr));
		addr.sun_family = AF_UNIX;
		strcpy(addr.sun_path, stale);
		ASSERT_EQ_INT(0, bind(fd, (struct sockaddr*)&addr, sizeof(addr)));
		close(fd);
		ASSERT_EQ_INT(0, stop(&f));
		uv_loop_init(&loop);
		srv = LINESRV_Create(&loop, COMMANDS, 1, NULL);
		ASSERT_EQ_INT(VPN_OK, LINESRV_Open(srv, stale, 0600));
		LINESRV_Destroy(srv);
		uv_run(&loop, UV_RUN_DEFAULT);
		ASSERT_EQ_INT(0, uv_loop_close(&loop));
		snprintf(stale, sizeof(stale), "%s/run", f.dir);
		rmdir(stale);
		rmdir(f.dir);
	}
}
