#include "vpn/log.h"

#include "vpn/error.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct fd_logger
{
	int fd;
	bool owns_fd;
	log_level_t level;
	pthread_mutex_t lock;
};

/** @brief Allocates a logger around an fd. */
static fd_logger_t* LOG_CreateFd(int fd, bool owns_fd, log_level_t level);
/** @brief ILogger.log implementation. */
static void LOG_VtblLog(void* self, log_level_t level, const char* fmt, va_list ap);
/** @brief ILogger.set_level implementation. */
static void LOG_VtblSetLevel(void* self, log_level_t level);
/** @brief ILogger.get_level implementation. */
static log_level_t LOG_VtblGetLevel(void* self);
/** @brief Writes all bytes, retrying on EINTR and short writes. */
static void LOG_WriteAll(int fd, const char* data, size_t len);

static const i_logger_vtbl_t LOG_FD_VTBL = {
	LOG_VtblLog,
	LOG_VtblSetLevel,
	LOG_VtblGetLevel,
};

static const char* const LOG_TAGS[] = { "ERROR", "WARN ", "INFO ", "DEBUG" };
static const char* const LOG_NAMES[] = { "error", "warn", "info", "debug" };

static fd_logger_t* LOG_CreateFd(int fd, bool owns_fd, log_level_t level)
{
	fd_logger_t* logger = calloc(1, sizeof(*logger));

	if (NULL == logger)
	{
		return NULL;
	}
	if (0 != pthread_mutex_init(&logger->lock, NULL))
	{
		free(logger);
		return NULL;
	}
	logger->fd = fd;
	logger->owns_fd = owns_fd;
	logger->level = level;
	return logger;
}

fd_logger_t* LOG_CreateStderr(log_level_t level)
{
	return LOG_CreateFd(STDERR_FILENO, false, level);
}

fd_logger_t* LOG_CreateFile(const char* path, log_level_t level)
{
	fd_logger_t* logger = NULL;
	int fd = -1;

	if (NULL == path)
	{
		return NULL;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
	if (0 > fd)
	{
		return NULL;
	}
	logger = LOG_CreateFd(fd, true, level);
	if (NULL == logger)
	{
		close(fd);
	}
	return logger;
}

void LOG_Destroy(fd_logger_t* logger)
{
	if (NULL == logger)
	{
		return;
	}
	if (logger->owns_fd)
	{
		close(logger->fd);
	}
	pthread_mutex_destroy(&logger->lock);
	free(logger);
}

i_logger_t LOG_AsLogger(fd_logger_t* logger)
{
	i_logger_t iface = { &LOG_FD_VTBL, logger };

	return iface;
}

static void LOG_WriteAll(int fd, const char* data, size_t len)
{
	while (0 < len)
	{
		ssize_t n = write(fd, data, len);

		if (0 > n)
		{
			if (EINTR == errno)
			{
				continue;
			}
			return;
		}
		data += n;
		len -= (size_t)n;
	}
}

static void LOG_VtblLog(void* self, log_level_t level, const char* fmt, va_list ap)
{
	fd_logger_t* logger = self;
	char line[LOG_LINE_MAX];
	char thread_name[16] = "?";
	struct timeval tv;
	struct tm tm_utc;
	size_t len = 0;
	size_t i = 0;
	int n = 0;

	if (NULL == logger || LOG_LEVEL_ERROR > level || LOG_LEVEL_DEBUG < level)
	{
		return;
	}
	pthread_mutex_lock(&logger->lock);
	if (level > logger->level)
	{
		pthread_mutex_unlock(&logger->lock);
		return;
	}
	pthread_mutex_unlock(&logger->lock);

	gettimeofday(&tv, NULL);
	gmtime_r(&tv.tv_sec, &tm_utc);
	(void)pthread_getname_np(pthread_self(), thread_name, sizeof(thread_name));
	n = snprintf(line, sizeof(line), "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ %s [%s] ",
	             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday, tm_utc.tm_hour,
	             tm_utc.tm_min, tm_utc.tm_sec, (long)(tv.tv_usec / 1000), LOG_TAGS[level],
	             thread_name);
	if (0 > n)
	{
		return;
	}
	len = (size_t)n;
	if (sizeof(line) - 1 <= len)
	{
		len = sizeof(line) - 2;
	}
	n = vsnprintf(line + len, sizeof(line) - 1 - len, fmt, ap);
	if (0 < n)
	{
		size_t msg_start = len;

		len += (size_t)n;
		if (sizeof(line) - 2 < len)
		{
			len = sizeof(line) - 2;
		}
		for (i = msg_start; len > i; ++i)
		{
			if ('\n' == line[i] || '\r' == line[i])
			{
				line[i] = ' ';
			}
		}
	}
	line[len++] = '\n';

	pthread_mutex_lock(&logger->lock);
	LOG_WriteAll(logger->fd, line, len);
	pthread_mutex_unlock(&logger->lock);
}

static void LOG_VtblSetLevel(void* self, log_level_t level)
{
	fd_logger_t* logger = self;

	if (NULL == logger || LOG_LEVEL_ERROR > level || LOG_LEVEL_DEBUG < level)
	{
		return;
	}
	pthread_mutex_lock(&logger->lock);
	logger->level = level;
	pthread_mutex_unlock(&logger->lock);
}

static log_level_t LOG_VtblGetLevel(void* self)
{
	fd_logger_t* logger = self;
	log_level_t level = LOG_LEVEL_INFO;

	if (NULL == logger)
	{
		return level;
	}
	pthread_mutex_lock(&logger->lock);
	level = logger->level;
	pthread_mutex_unlock(&logger->lock);
	return level;
}

void LOG_Write(i_logger_t logger, log_level_t level, const char* fmt, ...)
{
	va_list ap;

	if (NULL == logger.vtbl || NULL == fmt)
	{
		return;
	}
	va_start(ap, fmt);
	logger.vtbl->log(logger.self, level, fmt, ap);
	va_end(ap);
}

void LOG_SetLevel(i_logger_t logger, log_level_t level)
{
	if (NULL != logger.vtbl)
	{
		logger.vtbl->set_level(logger.self, level);
	}
}

int LOG_ParseLevel(const char* name, log_level_t* out)
{
	int i = 0;

	if (NULL == name || NULL == out)
	{
		return VPN_EINVAL;
	}
	for (i = 0; 4 > i; ++i)
	{
		if (0 == strcmp(name, LOG_NAMES[i]))
		{
			*out = (log_level_t)i;
			return VPN_OK;
		}
	}
	return VPN_EINVAL;
}

const char* LOG_LevelName(log_level_t level)
{
	if (LOG_LEVEL_ERROR > level || LOG_LEVEL_DEBUG < level)
	{
		return "unknown";
	}
	return LOG_NAMES[level];
}
