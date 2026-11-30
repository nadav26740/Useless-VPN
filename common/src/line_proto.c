#include "vpn/line_proto.h"

#include "vpn/error.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_MAX_COUNT 100000

struct line_reader
{
	char* buf;
	size_t cap;
	size_t start; /* first unconsumed byte */
	size_t end;   /* one past the last buffered byte */
};

static const char* const LINE_PREFIXES[] = { "OK", "ERR", "ROW", "EVENT" };

/** @brief Moves the unconsumed bytes to the front of the buffer. */
static void LINE_Compact(line_reader_t* reader);

static void LINE_Compact(line_reader_t* reader)
{
	if (0 < reader->start)
	{
		memmove(reader->buf, reader->buf + reader->start, reader->end - reader->start);
		reader->end -= reader->start;
		reader->start = 0;
	}
}

line_reader_t* LINE_CreateReader(size_t capacity)
{
	line_reader_t* reader = NULL;

	if (LINE_MAX_LEN > capacity)
	{
		return NULL;
	}
	reader = calloc(1, sizeof(*reader));
	if (NULL == reader)
	{
		return NULL;
	}
	reader->buf = malloc(capacity);
	if (NULL == reader->buf)
	{
		free(reader);
		return NULL;
	}
	reader->cap = capacity;
	return reader;
}

void LINE_DestroyReader(line_reader_t* reader)
{
	if (NULL != reader)
	{
		free(reader->buf);
		free(reader);
	}
}

void LINE_ResetReader(line_reader_t* reader)
{
	if (NULL != reader)
	{
		reader->start = 0;
		reader->end = 0;
	}
}

int LINE_ReaderSpace(line_reader_t* reader, char** ptr, size_t* space)
{
	if (NULL == reader || NULL == ptr || NULL == space)
	{
		return VPN_EINVAL;
	}
	LINE_Compact(reader);
	*ptr = reader->buf + reader->end;
	*space = reader->cap - reader->end;
	return VPN_OK;
}

void LINE_ReaderCommit(line_reader_t* reader, size_t n)
{
	if (NULL == reader)
	{
		return;
	}
	if (n > reader->cap - reader->end)
	{
		n = reader->cap - reader->end;
	}
	reader->end += n;
}

int LINE_ReaderAppend(line_reader_t* reader, const char* data, size_t len)
{
	if (NULL == reader || (NULL == data && 0 != len))
	{
		return VPN_EINVAL;
	}
	LINE_Compact(reader);
	if (len > reader->cap - reader->end)
	{
		return VPN_EBUSY;
	}
	memcpy(reader->buf + reader->end, data, len);
	reader->end += len;
	return VPN_OK;
}

int LINE_ReaderNext(line_reader_t* reader, char** line, size_t* len)
{
	size_t avail = 0;
	size_t scan = 0;
	char* begin = NULL;
	char* nl = NULL;
	size_t n = 0;

	if (NULL == reader || NULL == line)
	{
		return VPN_EINVAL;
	}
	avail = reader->end - reader->start;
	scan = (LINE_MAX_LEN < avail) ? LINE_MAX_LEN : avail;
	begin = reader->buf + reader->start;
	nl = memchr(begin, '\n', scan);
	if (NULL == nl)
	{
		return (LINE_MAX_LEN <= avail) ? VPN_EPROTO : VPN_EAGAIN;
	}
	n = (size_t)(nl - begin);
	*nl = '\0';
	if (0 < n && '\r' == begin[n - 1])
	{
		begin[--n] = '\0';
	}
	reader->start += (size_t)(nl - begin) + 1;
	*line = begin;
	if (NULL != len)
	{
		*len = n;
	}
	return VPN_OK;
}

size_t LINE_ReaderBuffered(const line_reader_t* reader)
{
	return (NULL == reader) ? 0 : reader->end - reader->start;
}

int LINE_Split(char* line, char** argv, int max_args, int* argc)
{
	int n = 0;
	char* p = line;

	if (NULL == line || NULL == argv || NULL == argc || 0 > max_args)
	{
		return VPN_EINVAL;
	}
	*argc = 0;
	while ('\0' != *p)
	{
		while (' ' == *p)
		{
			*p++ = '\0';
		}
		if ('\0' == *p)
		{
			break;
		}
		if (n == max_args)
		{
			return VPN_EINVAL;
		}
		argv[n++] = p;
		while ('\0' != *p && ' ' != *p)
		{
			++p;
		}
	}
	*argc = n;
	return VPN_OK;
}

int LINE_Format(char* out, size_t cap, size_t* len, line_kind_t kind, const char* fmt, ...)
{
	char tmp[LINE_MAX_LEN + 1];
	size_t pos = 0;
	size_t i = 0;

	if (NULL == out || LINE_KIND_OK > kind || LINE_KIND_EVENT < kind)
	{
		return VPN_EINVAL;
	}
	pos = strlen(LINE_PREFIXES[kind]);
	memcpy(tmp, LINE_PREFIXES[kind], pos);
	if (NULL != fmt && '\0' != fmt[0])
	{
		va_list ap;
		int n = 0;

		tmp[pos++] = ' ';
		va_start(ap, fmt);
		n = vsnprintf(tmp + pos, sizeof(tmp) - pos, fmt, ap);
		va_end(ap);
		if (0 > n || (size_t)n >= sizeof(tmp) - pos)
		{
			return VPN_EINVAL;
		}
		for (i = pos; pos + (size_t)n > i; ++i)
		{
			if ('\n' == tmp[i] || '\r' == tmp[i])
			{
				tmp[i] = ' ';
			}
		}
		pos += (size_t)n;
	}
	if (LINE_MAX_LEN < pos + 1 || cap < pos + 2)
	{
		return VPN_EINVAL;
	}
	memcpy(out, tmp, pos);
	out[pos++] = '\n';
	out[pos] = '\0';
	if (NULL != len)
	{
		*len = pos;
	}
	return VPN_OK;
}

line_kind_t LINE_Kind(const char* line)
{
	int i = 0;

	if (NULL == line)
	{
		return LINE_KIND_OTHER;
	}
	for (i = 0; 4 > i; ++i)
	{
		size_t n = strlen(LINE_PREFIXES[i]);

		if (0 == strncmp(line, LINE_PREFIXES[i], n) && ('\0' == line[n] || ' ' == line[n]))
		{
			return (line_kind_t)i;
		}
	}
	return LINE_KIND_OTHER;
}

const char* LINE_Rest(const char* line)
{
	const char* sp = NULL;

	if (NULL == line)
	{
		return "";
	}
	sp = strchr(line, ' ');
	return (NULL == sp) ? "" : sp + 1;
}

int LINE_ParseCount(const char* line, size_t* count)
{
	const char* p = NULL;
	size_t n = 0;

	if (NULL == line || NULL == count)
	{
		return VPN_EINVAL;
	}
	if (0 != strncmp(line, "OK count=", 9))
	{
		return VPN_EPROTO;
	}
	p = line + 9;
	if ('\0' == *p)
	{
		return VPN_EPROTO;
	}
	while ('0' <= *p && '9' >= *p)
	{
		n = n * 10 + (size_t)(*p - '0');
		if (LINE_MAX_COUNT < n)
		{
			return VPN_EPROTO;
		}
		++p;
	}
	if ('\0' != *p)
	{
		return VPN_EPROTO;
	}
	*count = n;
	return VPN_OK;
}
