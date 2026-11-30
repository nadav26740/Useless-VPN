/**
 * @file line_server.h
 * @brief LineServer (prefix LINESRV_): the Unix-socket text-line server shared by the client's
 *        ControlServer and the server's AdminServer (SRD/docs/04 §4, SRD/docs/10 §6, decision S17).
 *
 * Each received line is split into fields and dispatched to the handler whose name matches the
 * first field; an empty line or an unknown name gets `ERR bad_command`. A line longer than
 * LINE_MAX_LEN gets `ERR line_too_long` and the connection is closed.
 *
 * Every command gets exactly one reply, in order. A handler replies with LINESRV_Reply or
 * LINESRV_ReplyRows, either before returning or later (a deferred reply, for example after a
 * network round trip). While a reply is pending, the client's next lines wait in its buffer.
 * Clients are addressed by a numeric id, so a reply to a client that has gone away is simply
 * dropped. EVENT lines (LINESRV_Broadcast) go only to subscribed clients.
 *
 * Single-threaded: every call must be made on the thread that runs the loop.
 */
#ifndef VPN_LINE_SERVER_H
#define VPN_LINE_SERVER_H

#include "vpn/line_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <uv.h>

#define LINESRV_MAX_CLIENTS 64
#define LINESRV_READ_BUFFER (4 * LINE_MAX_LEN)

typedef struct line_server line_server_t;
typedef uint64_t line_client_id_t;

/**
 * Command handler. argv[0] is the command name; argv points into a buffer that is valid only
 * during the call. The handler must reply exactly once (now or later) or close the client.
 */
typedef void (*line_cmd_fn_t)(void* ctx, line_server_t* srv, line_client_id_t client, int argc,
                              char** argv);

/** Called once when a client disconnects or is closed (not during LINESRV_Destroy). */
typedef void (*line_disconnect_fn_t)(void* ctx, line_server_t* srv, line_client_id_t client);

typedef struct
{
	const char* name;
	line_cmd_fn_t fn;
} line_command_t;

/**
 * @brief Creates a server (not listening yet).
 * @param loop Loop the server runs on.
 * @param commands Command table; must stay valid for the server's lifetime.
 * @param count Number of commands.
 * @param ctx Context passed to every handler.
 * @return The server, or NULL on NULL arguments or out of memory.
 */
line_server_t* LINESRV_Create(uv_loop_t* loop, const line_command_t* commands, size_t count,
                              void* ctx);

/**
 * @brief Sets the optional disconnect callback.
 * @param srv Server.
 * @param fn Callback (NULL to clear).
 */
void LINESRV_SetDisconnectHandler(line_server_t* srv, line_disconnect_fn_t fn);

/**
 * @brief Starts listening on a Unix socket. Creates the parent directory (0755) if it is missing,
 *        removes a stale socket file first, and sets the socket file mode.
 * @param srv Server.
 * @param path Socket path.
 * @param mode Socket file mode, e.g. 0600.
 * @return VPN_OK; VPN_EINVAL for NULL arguments, a path too long or a server already listening;
 *         VPN_EBUSY when path exists and isn't a socket; VPN_EIO when mkdir, bind, chmod or listen
 *         fails.
 */
int LINESRV_Open(line_server_t* srv, const char* path, mode_t mode);

/**
 * @brief Sends the reply to the client's pending command (a '\n' is added if missing).
 * @param srv Server.
 * @param client Client id.
 * @param line Reply line, e.g. "OK" or "ERR busy".
 * @return VPN_OK; VPN_EINVAL for NULL arguments, a too long line or no pending command;
 *         VPN_ECLOSED when the client is gone.
 */
int LINESRV_Reply(line_server_t* srv, line_client_id_t client, const char* line);

/**
 * @brief Sends a list reply: `OK count=<n>` then one `ROW <row>` line per row.
 * @param srv Server.
 * @param client Client id.
 * @param rows Row texts without the "ROW " prefix.
 * @param count Number of rows.
 * @return As LINESRV_Reply.
 */
int LINESRV_ReplyRows(line_server_t* srv, line_client_id_t client, const char* const* rows,
                      size_t count);

/**
 * @brief Sends a line to every subscribed client (a '\n' is added if missing).
 * @param srv Server.
 * @param line Line, normally "EVENT ...".
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or a too long line.
 */
int LINESRV_Broadcast(line_server_t* srv, const char* line);

/**
 * @brief Marks a client as subscribed to broadcasts.
 * @param srv Server.
 * @param client Client id.
 * @return VPN_OK; VPN_EINVAL for NULL srv; VPN_ECLOSED when the client is gone.
 */
int LINESRV_Subscribe(line_server_t* srv, line_client_id_t client);

/**
 * @brief Closes a client after its queued writes are flushed. Its pending command, if any, is
 *        dropped.
 * @param srv Server.
 * @param client Client id.
 * @return VPN_OK; VPN_EINVAL for NULL srv; VPN_ECLOSED when the client is already gone.
 */
int LINESRV_CloseClient(line_server_t* srv, line_client_id_t client);

/** @brief Number of connected clients. @param srv Server. @return Count. */
size_t LINESRV_ClientCount(const line_server_t* srv);

/**
 * @brief Closes the listener and every client, removes the socket file and frees the server once
 *        the loop has run the close callbacks. No callback is called after this.
 * @param srv Server; NULL is ignored.
 */
void LINESRV_Destroy(line_server_t* srv);

#endif /* VPN_LINE_SERVER_H */
