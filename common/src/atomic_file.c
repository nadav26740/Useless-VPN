#include "atomic_file.h"

#include "vpn/error.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/** @brief fsyncs the directory containing path (best effort). */
static void ATOMIC_SyncDir(const char* path);

static void ATOMIC_SyncDir(const char* path)
{
	char dir[PATH_MAX];
	char* slash = NULL;
	int fd = -1;

	if (sizeof(dir) <= strlen(path))
	{
		return;
	}
	strcpy(dir, path);
	slash = strrchr(dir, '/');
	if (NULL == slash)
	{
		strcpy(dir, ".");
	}
	else if (slash == dir)
	{
		dir[1] = '\0';
	}
	else
	{
		*slash = '\0';
	}
	fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (0 <= fd)
	{
		(void)fsync(fd);
		close(fd);
	}
}

int ATOMIC_WriteFile(const char* path, const void* data, size_t len, mode_t mode)
{
	char tmp[PATH_MAX];
	const char* p = data;
	int fd = -1;

	if (NULL == path || (NULL == data && 0 != len))
	{
		return VPN_EINVAL;
	}
	if ((int)sizeof(tmp) <= snprintf(tmp, sizeof(tmp), "%s.tmp", path))
	{
		return VPN_EINVAL;
	}
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, mode);
	if (0 > fd)
	{
		return VPN_EIO;
	}
	if (0 != fchmod(fd, mode))
	{
		goto fail;
	}
	while (0 < len)
	{
		ssize_t n = write(fd, p, len);

		if (0 > n)
		{
			if (EINTR == errno)
			{
				continue;
			}
			goto fail;
		}
		p += n;
		len -= (size_t)n;
	}
	if (0 != fsync(fd))
	{
		goto fail;
	}
	if (0 != close(fd))
	{
		fd = -1;
		goto fail;
	}
	fd = -1;
	if (0 != rename(tmp, path))
	{
		goto fail;
	}
	ATOMIC_SyncDir(path);
	return VPN_OK;

fail:
	if (0 <= fd)
	{
		close(fd);
	}
	unlink(tmp);
	return VPN_EIO;
}

int ATOMIC_ReadFile(const char* path, size_t max_len, char** out, size_t* len)
{
	struct stat st;
	char* buf = NULL;
	size_t have = 0;
	int fd = -1;

	if (NULL == path || NULL == out)
	{
		return VPN_EINVAL;
	}
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (0 > fd)
	{
		return VPN_EIO;
	}
	if (0 != fstat(fd, &st) || !S_ISREG(st.st_mode) || (off_t)max_len < st.st_size)
	{
		close(fd);
		return VPN_EIO;
	}
	buf = malloc((size_t)st.st_size + 1);
	if (NULL == buf)
	{
		close(fd);
		return VPN_ENOMEM;
	}
	while (have < (size_t)st.st_size)
	{
		ssize_t n = read(fd, buf + have, (size_t)st.st_size - have);

		if (0 > n && EINTR == errno)
		{
			continue;
		}
		if (0 >= n)
		{
			break;
		}
		have += (size_t)n;
	}
	close(fd);
	buf[have] = '\0';
	*out = buf;
	if (NULL != len)
	{
		*len = have;
	}
	return VPN_OK;
}
