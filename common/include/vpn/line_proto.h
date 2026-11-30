/**
 * @file line_proto.h
 * @brief Line protocol helpers (prefix LINE_) for the client control socket and the server admin
 *        socket: SRD/docs/04-config-and-control.md §4 and SRD/docs/10-server-config-and-admin.md §6.
 *
 * Lines are UTF-8 text ending in '\n', at most LINE_MAX_LEN bytes including the '\n'. Fields are
 * separated by spaces. Replies start with OK, ERR or ROW; asynchronous lines start with EVENT.
 */
#ifndef VPN_LINE_PROTO_H
#define VPN_LINE_PROTO_H

#include <stddef.h>

#define LINE_MAX_LEN 1024 /**< Longest line, including the trailing '\n'. */
#define LINE_MAX_ARGS 16

typedef enum
{
	LINE_KIND_OK = 0,
	LINE_KIND_ERR,
	LINE_KIND_ROW,
	LINE_KIND_EVENT,
	LINE_KIND_OTHER
} line_kind_t;

typedef struct line_reader line_reader_t;

/**
 * @brief Creates a line reader with a fixed buffer.
 * @param capacity Buffer size; at least LINE_MAX_LEN.
 * @return The reader, or NULL on a too-small capacity or out of memory.
 */
line_reader_t* LINE_CreateReader(size_t capacity);

/** @brief Destroys a reader. @param reader Reader; NULL is ignored. */
void LINE_DestroyReader(line_reader_t* reader);

/** @brief Drops every buffered byte. @param reader Reader. */
void LINE_ResetReader(line_reader_t* reader);

/**
 * @brief Gives the free space at the end of the buffer, for reading straight into it (for
 *        example from a libuv alloc callback). Consumed lines are compacted away first.
 * @param reader Reader.
 * @param ptr Receives the start of the free space.
 * @param space Receives its size (may be 0 when the buffer is full).
 * @return VPN_OK, or VPN_EINVAL for NULL arguments.
 */
int LINE_ReaderSpace(line_reader_t* reader, char** ptr, size_t* space);

/**
 * @brief Marks n bytes written into the space from LINE_ReaderSpace as buffered.
 * @param reader Reader.
 * @param n Bytes written (clamped to the free space).
 */
void LINE_ReaderCommit(line_reader_t* reader, size_t n);

/**
 * @brief Copies bytes into the buffer.
 * @param reader Reader.
 * @param data Bytes.
 * @param len Number of bytes.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EBUSY when they don't all fit (nothing is
 *         copied then).
 */
int LINE_ReaderAppend(line_reader_t* reader, const char* data, size_t len);

/**
 * @brief Takes the next complete line. The '\n' (and a '\r' before it) is removed and the line is
 *        NUL-terminated in place; it stays valid until the next call that changes the reader.
 * @param reader Reader.
 * @param line Receives the line.
 * @param len Receives its length (may be NULL).
 * @return VPN_OK; VPN_EAGAIN when no complete line is buffered; VPN_EPROTO when the next line is
 *         longer than LINE_MAX_LEN (reply ERR line_too_long and close); VPN_EINVAL for NULL.
 */
int LINE_ReaderNext(line_reader_t* reader, char** line, size_t* len);

/** @brief Number of buffered, not yet returned bytes. @param reader Reader. @return Bytes. */
size_t LINE_ReaderBuffered(const line_reader_t* reader);

/**
 * @brief Splits a line in place into space-separated fields (runs of spaces count as one).
 * @param line Mutable NUL-terminated line.
 * @param argv Receives pointers to the fields.
 * @param max_args Size of argv.
 * @param argc Receives the number of fields (0 for an empty line).
 * @return VPN_OK; VPN_EINVAL for NULL arguments or more than max_args fields.
 */
int LINE_Split(char* line, char** argv, int max_args, int* argc);

/**
 * @brief Formats a whole line: the kind's prefix ("OK", "ERR", "ROW", "EVENT"), a space and the
 *        formatted text when fmt is not empty, and '\n'. Newlines in the text become spaces.
 * @param out Output buffer.
 * @param cap Size of out.
 * @param len Receives the line length including '\n' (may be NULL).
 * @param kind LINE_KIND_OK, LINE_KIND_ERR, LINE_KIND_ROW or LINE_KIND_EVENT.
 * @param fmt printf-style format; NULL or "" for the bare prefix.
 * @return VPN_OK; VPN_EINVAL for NULL out, a bad kind, or a line longer than LINE_MAX_LEN or cap.
 */
int LINE_Format(char* out, size_t cap, size_t* len, line_kind_t kind, const char* fmt, ...)
	__attribute__((format(printf, 5, 6)));

/**
 * @brief Classifies a line by its first field.
 * @param line Line without '\n'.
 * @return The kind; LINE_KIND_OTHER for NULL or anything else.
 */
line_kind_t LINE_Kind(const char* line);

/**
 * @brief Returns the text after the first field and one space ("" when there is none).
 * @param line Line without '\n'.
 * @return Pointer into line; "" for NULL.
 */
const char* LINE_Rest(const char* line);

/**
 * @brief Parses the `OK count=<n>` header of a list reply.
 * @param line Line without '\n'.
 * @param count Receives n.
 * @return VPN_OK; VPN_EINVAL for NULL arguments; VPN_EPROTO when the line isn't exactly
 *         "OK count=<decimal>" with n <= 100000.
 */
int LINE_ParseCount(const char* line, size_t* count);

#endif /* VPN_LINE_PROTO_H */
