/**
 * @file log.h
 * @brief ILogger interface and the stderr / file loggers (prefix LOG_).
 *
 * Every logger is thread safe: a line is formatted first and then written with a single
 * write() while holding the logger's mutex, so lines from different threads never interleave.
 * Line format: `2026-11-30T16:52:00.123Z INFO  [main] message`. The thread name comes from
 * pthread_getname_np (programs name their threads "main" and "net").
 *
 * Never pass keys, secrets or packet payloads to a logger.
 */
#ifndef VPN_LOG_H
#define VPN_LOG_H

#include <stdarg.h>

typedef enum
{
	LOG_LEVEL_ERROR = 0,
	LOG_LEVEL_WARN = 1,
	LOG_LEVEL_INFO = 2,
	LOG_LEVEL_DEBUG = 3
} log_level_t;

/** Longest line written, including the trailing newline. Longer messages are truncated. */
#define LOG_LINE_MAX 1024

typedef struct
{
	void (*log)(void* self, log_level_t level, const char* fmt, va_list ap);
	void (*set_level)(void* self, log_level_t level);
	log_level_t (*get_level)(void* self);
} i_logger_vtbl_t;

/** ILogger: an interface value (vtable + object). */
typedef struct
{
	const i_logger_vtbl_t* vtbl;
	void* self;
} i_logger_t;

/** Concrete logger writing to a file descriptor (StderrLogger and FileLogger). */
typedef struct fd_logger fd_logger_t;

/**
 * @brief Creates a logger that writes to stderr (StderrLogger).
 * @param level Lowest-priority level that is still written.
 * @return The logger, or NULL when out of memory or the mutex can't be created.
 */
fd_logger_t* LOG_CreateStderr(log_level_t level);

/**
 * @brief Creates a logger that appends to a file (FileLogger). The file is created with mode 0640.
 * @param path File path.
 * @param level Lowest-priority level that is still written.
 * @return The logger, or NULL when path is NULL, the file can't be opened, or out of memory.
 */
fd_logger_t* LOG_CreateFile(const char* path, log_level_t level);

/**
 * @brief Destroys a logger and closes its file (stderr is never closed).
 * @param logger Logger to destroy; NULL is ignored. No other thread may be using it.
 */
void LOG_Destroy(fd_logger_t* logger);

/**
 * @brief Returns the ILogger view of a concrete logger.
 * @param logger Logger; must stay alive while the interface is used.
 * @return The interface value.
 */
i_logger_t LOG_AsLogger(fd_logger_t* logger);

/**
 * @brief Formats and writes one log line if level is enabled.
 * @param logger Interface; a NULL vtbl makes this a no-op.
 * @param level Message level.
 * @param fmt printf-style format.
 */
void LOG_Write(i_logger_t logger, log_level_t level, const char* fmt, ...)
	__attribute__((format(printf, 3, 4)));

/**
 * @brief Changes the level of a logger.
 * @param logger Interface; a NULL vtbl is ignored.
 * @param level New level.
 */
void LOG_SetLevel(i_logger_t logger, log_level_t level);

/**
 * @brief Parses a level name.
 * @param name "error", "warn", "info" or "debug".
 * @param out Receives the level.
 * @return VPN_OK, or VPN_EINVAL for NULL arguments or an unknown name.
 */
int LOG_ParseLevel(const char* name, log_level_t* out);

/**
 * @brief Returns the lowercase name of a level ("error", "warn", "info", "debug").
 * @param level Level.
 * @return Static string; "unknown" for out-of-range values.
 */
const char* LOG_LevelName(log_level_t level);

#define LOG_ERROR(lg, ...) LOG_Write((lg), LOG_LEVEL_ERROR, __VA_ARGS__)
#define LOG_WARN(lg, ...) LOG_Write((lg), LOG_LEVEL_WARN, __VA_ARGS__)
#define LOG_INFO(lg, ...) LOG_Write((lg), LOG_LEVEL_INFO, __VA_ARGS__)
#define LOG_DEBUG(lg, ...) LOG_Write((lg), LOG_LEVEL_DEBUG, __VA_ARGS__)

#endif /* VPN_LOG_H */
