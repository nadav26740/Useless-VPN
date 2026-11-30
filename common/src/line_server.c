#include "vpn/line_server.h"

#include "vpn/error.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct line_client
{
	uv_pipe_t pipe;
	line_server_t* srv;
	line_client_id_t id;
	line_reader_t* reader;
	bool awaiting;     /* a command was dispatched and its reply hasn't been sent */
	bool dispatching;  /* inside a handler call */
	bool subscribed;
	bool reading;
	bool closing;      /* no more input processed or output sent */
	bool close_called; /* uv_close was called */
	struct line_client* next;
} line_client_t;

struct line_server
{
	uv_loop_t* loop;
	const line_command_t* commands;
	size_t command_count;
	void* ctx;
	line_disconnect_fn_t on_disconnect;
	uv_pipe_t listener;
	bool listening;
	char path[sizeof(((struct sockaddr_un*)0)->sun_path)];
	line_client_t* clients;
	size_t client_count;
	line_client_id_t next_id;
	size_t open_handles;
	bool destroying;
};

typedef struct
{
	uv_write_t req;
	char data[];
} line_write_t;

/** @brief Frees the server once destroying and every handle is closed. */
static void LINESRV_MaybeFree(line_server_t* srv);
/** @brief Finds a live (not closing) client by id. */
static line_client_t* LINESRV_Find(const line_server_t* srv, line_client_id_t id);
/** @brief Queues one line (adds '\n' if missing) on a client. */
static int LINESRV_Write(line_client_t* c, const char* line);
/** @brief uv_write callback: frees the request. */
static void LINESRV_OnWrite(uv_write_t* req, int status);
/** @brief Starts closing a client, optionally after flushing its writes. */
static void LINESRV_StartClose(line_client_t* c, bool flush, bool notify);
/** @brief uv_shutdown callback: closes the handle. */
static void LINESRV_OnShutdown(uv_shutdown_t* req, int status);
/** @brief uv_close callback of a client: unlinks and frees it. */
static void LINESRV_OnClientClosed(uv_handle_t* handle);
/** @brief uv_close callback of the listener. */
static void LINESRV_OnListenerClosed(uv_handle_t* handle);
/** @brief uv_listen callback: accepts a client. */
static void LINESRV_OnConnection(uv_stream_t* server, int status);
/** @brief Read allocation: hands out the free space of the client's line reader. */
static void LINESRV_OnAlloc(uv_handle_t* handle, size_t suggested, uv_buf_t* buf);
/** @brief Read callback. */
static void LINESRV_OnRead(uv_stream_t* stream, ssize_t nread, const uv_buf_t* buf);
/** @brief Dispatches buffered lines while no reply is pending; resumes reading. */
static void LINESRV_Process(line_client_t* c);
/** @brief Dispatches one line. */
static void LINESRV_Dispatch(line_client_t* c, char* line);
/** @brief Marks the pending command answered and continues with the next lines. */
static void LINESRV_Complete(line_client_t* c);
/** @brief Creates the parent directory of path if it is missing. */
static int LINESRV_MakeParent(const char* path);

line_server_t* LINESRV_Create(uv_loop_t* loop, const line_command_t* commands, size_t count,
                              void* ctx)
{
	line_server_t* srv = NULL;

	if (NULL == loop || (NULL == commands && 0 != count))
	{
		return NULL;
	}
	srv = calloc(1, sizeof(*srv));
	if (NULL == srv)
	{
		return NULL;
	}
	srv->loop = loop;
	srv->commands = commands;
	srv->command_count = count;
	srv->ctx = ctx;
	srv->next_id = 1;
	return srv;
}

void LINESRV_SetDisconnectHandler(line_server_t* srv, line_disconnect_fn_t fn)
{
	if (NULL != srv)
	{
		srv->on_disconnect = fn;
	}
}

static int LINESRV_MakeParent(const char* path)
{
	char dir[PATH_MAX];
	char* slash = NULL;
	struct stat st;

	if (sizeof(dir) <= strlen(path))
	{
		return VPN_EINVAL;
	}
	strcpy(dir, path);
	slash = strrchr(dir, '/');
	if (NULL == slash || slash == dir)
	{
		return VPN_OK;
	}
	*slash = '\0';
	if (0 == stat(dir, &st))
	{
		return S_ISDIR(st.st_mode) ? VPN_OK : VPN_EIO;
	}
	return (0 == mkdir(dir, 0755) || EEXIST == errno) ? VPN_OK : VPN_EIO;
}

int LINESRV_Open(line_server_t* srv, const char* path, mode_t mode)
{
	struct stat st;
	mode_t old_mask = 0;
	int rc = VPN_OK;

	if (NULL == srv || NULL == path || srv->listening || srv->destroying ||
	    sizeof(srv->path) <= strlen(path))
	{
		return VPN_EINVAL;
	}
	rc = LINESRV_MakeParent(path);
	if (VPN_OK != rc)
	{
		return rc;
	}
	if (0 == lstat(path, &st))
	{
		if (!S_ISSOCK(st.st_mode))
		{
			return VPN_EBUSY;
		}
		unlink(path);
	}
	if (0 != uv_pipe_init(srv->loop, &srv->listener, 0))
	{
		return VPN_EIO;
	}
	srv->listener.data = srv;
	++srv->open_handles;
	srv->listening = true;
	strcpy(srv->path, path);
	/* Create the socket file with the final mode from the start (no window with wider access). */
	old_mask = umask((mode_t)(~mode & 0777));
	rc = uv_pipe_bind(&srv->listener, path);
	umask(old_mask);
	if (0 != rc || 0 != chmod(path, mode) ||
	    0 != uv_listen((uv_stream_t*)&srv->listener, 16, LINESRV_OnConnection))
	{
		if (0 == rc)
		{
			unlink(path);
		}
		srv->listening = false;
		srv->path[0] = '\0';
		uv_close((uv_handle_t*)&srv->listener, LINESRV_OnListenerClosed);
		return VPN_EIO;
	}
	return VPN_OK;
}

static void LINESRV_MaybeFree(line_server_t* srv)
{
	if (srv->destroying && 0 == srv->open_handles)
	{
		free(srv);
	}
}

static line_client_t* LINESRV_Find(const line_server_t* srv, line_client_id_t id)
{
	line_client_t* c = NULL;

	for (c = srv->clients; NULL != c; c = c->next)
	{
		if (id == c->id)
		{
			return c->closing ? NULL : c;
		}
	}
	return NULL;
}

static void LINESRV_OnWrite(uv_write_t* req, int status)
{
	(void)status;
	free(req);
}

static int LINESRV_Write(line_client_t* c, const char* line)
{
	size_t len = strlen(line);
	bool add_nl = 0 == len || '\n' != line[len - 1];
	size_t total = len + (add_nl ? 1 : 0);
	line_write_t* w = NULL;
	uv_buf_t buf;

	if (LINE_MAX_LEN < total)
	{
		return VPN_EINVAL;
	}
	if (c->closing)
	{
		return VPN_ECLOSED;
	}
	w = malloc(sizeof(*w) + total);
	if (NULL == w)
	{
		return VPN_ENOMEM;
	}
	memcpy(w->data, line, len);
	if (add_nl)
	{
		w->data[len] = '\n';
	}
	buf = uv_buf_init(w->data, (unsigned int)total);
	if (0 != uv_write(&w->req, (uv_stream_t*)&c->pipe, &buf, 1, LINESRV_OnWrite))
	{
		free(w);
		LINESRV_StartClose(c, false, true);
		return VPN_ECLOSED;
	}
	return VPN_OK;
}

static void LINESRV_StartClose(line_client_t* c, bool flush, bool notify)
{
	line_server_t* srv = c->srv;

	if (c->closing)
	{
		return;
	}
	c->closing = true;
	c->awaiting = false;
	if (c->reading)
	{
		uv_read_stop((uv_stream_t*)&c->pipe);
		c->reading = false;
	}
	if (notify && NULL != srv->on_disconnect && !srv->destroying)
	{
		srv->on_disconnect(srv->ctx, srv, c->id);
	}
	if (flush)
	{
		uv_shutdown_t* req = malloc(sizeof(*req));

		if (NULL != req && 0 == uv_shutdown(req, (uv_stream_t*)&c->pipe, LINESRV_OnShutdown))
		{
			return;
		}
		free(req);
	}
	c->close_called = true;
	uv_close((uv_handle_t*)&c->pipe, LINESRV_OnClientClosed);
}

static void LINESRV_OnShutdown(uv_shutdown_t* req, int status)
{
	line_client_t* c = req->handle->data;

	(void)status;
	free(req);
	if (!c->close_called)
	{
		c->close_called = true;
		uv_close((uv_handle_t*)&c->pipe, LINESRV_OnClientClosed);
	}
}

static void LINESRV_OnClientClosed(uv_handle_t* handle)
{
	line_client_t* c = handle->data;
	line_server_t* srv = c->srv;
	line_client_t** link = &srv->clients;

	while (NULL != *link && c != *link)
	{
		link = &(*link)->next;
	}
	if (NULL != *link)
	{
		*link = c->next;
		--srv->client_count;
	}
	LINE_DestroyReader(c->reader);
	free(c);
	--srv->open_handles;
	LINESRV_MaybeFree(srv);
}

static void LINESRV_OnListenerClosed(uv_handle_t* handle)
{
	line_server_t* srv = handle->data;

	--srv->open_handles;
	LINESRV_MaybeFree(srv);
}

static void LINESRV_OnConnection(uv_stream_t* server, int status)
{
	line_server_t* srv = server->data;
	line_client_t* c = NULL;

	if (0 > status || srv->destroying)
	{
		return;
	}
	c = calloc(1, sizeof(*c));
	if (NULL == c)
	{
		return;
	}
	if (0 != uv_pipe_init(srv->loop, &c->pipe, 0))
	{
		free(c);
		return;
	}
	c->pipe.data = c;
	c->srv = srv;
	c->id = srv->next_id++;
	c->next = srv->clients;
	srv->clients = c;
	++srv->client_count;
	++srv->open_handles;
	c->reader = LINE_CreateReader(LINESRV_READ_BUFFER);
	if (NULL == c->reader || 0 != uv_accept(server, (uv_stream_t*)&c->pipe) ||
	    LINESRV_MAX_CLIENTS < srv->client_count)
	{
		LINESRV_StartClose(c, false, false);
		return;
	}
	if (0 == uv_read_start((uv_stream_t*)&c->pipe, LINESRV_OnAlloc, LINESRV_OnRead))
	{
		c->reading = true;
	}
	else
	{
		LINESRV_StartClose(c, false, false);
	}
}

static void LINESRV_OnAlloc(uv_handle_t* handle, size_t suggested, uv_buf_t* buf)
{
	line_client_t* c = handle->data;
	char* ptr = NULL;
	size_t space = 0;

	(void)suggested;
	(void)LINE_ReaderSpace(c->reader, &ptr, &space);
	*buf = uv_buf_init(ptr, (unsigned int)space);
}

static void LINESRV_OnRead(uv_stream_t* stream, ssize_t nread, const uv_buf_t* buf)
{
	line_client_t* c = stream->data;

	(void)buf;
	if (0 < nread)
	{
		LINE_ReaderCommit(c->reader, (size_t)nread);
		LINESRV_Process(c);
	}
	else if (UV_ENOBUFS == nread)
	{
		/* Buffer full while a reply is pending: wait for the reply before reading more. */
		uv_read_stop(stream);
		c->reading = false;
	}
	else if (0 > nread)
	{
		LINESRV_StartClose(c, false, true);
	}
}

static void LINESRV_Dispatch(line_client_t* c, char* line)
{
	line_server_t* srv = c->srv;
	char* argv[LINE_MAX_ARGS];
	int argc = 0;
	size_t i = 0;

	if (VPN_OK != LINE_Split(line, argv, LINE_MAX_ARGS, &argc) || 0 == argc)
	{
		(void)LINESRV_Write(c, "ERR bad_command");
		return;
	}
	for (i = 0; srv->command_count > i; ++i)
	{
		if (0 == strcmp(srv->commands[i].name, argv[0]))
		{
			c->awaiting = true;
			c->dispatching = true;
			srv->commands[i].fn(srv->ctx, srv, c->id, argc, argv);
			c->dispatching = false;
			return;
		}
	}
	(void)LINESRV_Write(c, "ERR bad_command");
}

static void LINESRV_Process(line_client_t* c)
{
	char* line = NULL;
	char* ptr = NULL;
	size_t space = 0;

	while (!c->closing && !c->awaiting)
	{
		int rc = LINE_ReaderNext(c->reader, &line, NULL);

		if (VPN_EAGAIN == rc)
		{
			break;
		}
		if (VPN_OK != rc)
		{
			(void)LINESRV_Write(c, "ERR line_too_long");
			LINESRV_StartClose(c, true, true);
			return;
		}
		LINESRV_Dispatch(c, line);
	}
	if (!c->closing && !c->reading)
	{
		(void)LINE_ReaderSpace(c->reader, &ptr, &space);
		if (0 < space &&
		    0 == uv_read_start((uv_stream_t*)&c->pipe, LINESRV_OnAlloc, LINESRV_OnRead))
		{
			c->reading = true;
		}
	}
}

static void LINESRV_Complete(line_client_t* c)
{
	c->awaiting = false;
	if (!c->dispatching)
	{
		LINESRV_Process(c);
	}
}

int LINESRV_Reply(line_server_t* srv, line_client_id_t client, const char* line)
{
	line_client_t* c = NULL;
	int rc = VPN_OK;

	if (NULL == srv || NULL == line)
	{
		return VPN_EINVAL;
	}
	c = LINESRV_Find(srv, client);
	if (NULL == c)
	{
		return VPN_ECLOSED;
	}
	if (!c->awaiting)
	{
		return VPN_EINVAL;
	}
	rc = LINESRV_Write(c, line);
	if (VPN_EINVAL == rc)
	{
		return rc;
	}
	LINESRV_Complete(c);
	return rc;
}

int LINESRV_ReplyRows(line_server_t* srv, line_client_id_t client, const char* const* rows,
                      size_t count)
{
	char line[LINE_MAX_LEN + 1];
	line_client_t* c = NULL;
	size_t i = 0;

	if (NULL == srv || (NULL == rows && 0 != count))
	{
		return VPN_EINVAL;
	}
	c = LINESRV_Find(srv, client);
	if (NULL == c)
	{
		return VPN_ECLOSED;
	}
	if (!c->awaiting)
	{
		return VPN_EINVAL;
	}
	for (i = 0; count > i; ++i)
	{
		if (NULL == rows[i] || LINE_MAX_LEN < strlen(rows[i]) + 5)
		{
			return VPN_EINVAL;
		}
	}
	snprintf(line, sizeof(line), "OK count=%zu", count);
	(void)LINESRV_Write(c, line);
	for (i = 0; count > i; ++i)
	{
		snprintf(line, sizeof(line), "ROW %s", rows[i]);
		(void)LINESRV_Write(c, line);
	}
	LINESRV_Complete(c);
	return VPN_OK;
}

int LINESRV_Broadcast(line_server_t* srv, const char* line)
{
	line_client_t* c = NULL;
	line_client_t* next = NULL;
	size_t len = 0;

	if (NULL == srv || NULL == line)
	{
		return VPN_EINVAL;
	}
	len = strlen(line);
	if (LINE_MAX_LEN < len + ((0 < len && '\n' == line[len - 1]) ? 0 : 1))
	{
		return VPN_EINVAL;
	}
	for (c = srv->clients; NULL != c; c = next)
	{
		next = c->next;
		if (c->subscribed && !c->closing)
		{
			(void)LINESRV_Write(c, line);
		}
	}
	return VPN_OK;
}

int LINESRV_Subscribe(line_server_t* srv, line_client_id_t client)
{
	line_client_t* c = NULL;

	if (NULL == srv)
	{
		return VPN_EINVAL;
	}
	c = LINESRV_Find(srv, client);
	if (NULL == c)
	{
		return VPN_ECLOSED;
	}
	c->subscribed = true;
	return VPN_OK;
}

int LINESRV_CloseClient(line_server_t* srv, line_client_id_t client)
{
	line_client_t* c = NULL;

	if (NULL == srv)
	{
		return VPN_EINVAL;
	}
	c = LINESRV_Find(srv, client);
	if (NULL == c)
	{
		return VPN_ECLOSED;
	}
	LINESRV_StartClose(c, true, true);
	return VPN_OK;
}

size_t LINESRV_ClientCount(const line_server_t* srv)
{
	return (NULL == srv) ? 0 : srv->client_count;
}

void LINESRV_Destroy(line_server_t* srv)
{
	line_client_t* c = NULL;

	if (NULL == srv || srv->destroying)
	{
		return;
	}
	srv->destroying = true;
	if (srv->listening)
	{
		srv->listening = false;
		uv_close((uv_handle_t*)&srv->listener, LINESRV_OnListenerClosed);
		unlink(srv->path);
	}
	for (c = srv->clients; NULL != c; c = c->next)
	{
		c->closing = true;
		c->awaiting = false;
		if (c->reading)
		{
			uv_read_stop((uv_stream_t*)&c->pipe);
			c->reading = false;
		}
		if (!c->close_called)
		{
			c->close_called = true;
			uv_close((uv_handle_t*)&c->pipe, LINESRV_OnClientClosed);
		}
	}
	LINESRV_MaybeFree(srv);
}
