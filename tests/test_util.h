/**
 * @file test_util.h
 * @brief Small helpers shared by unit tests: temporary directories and whole-file reads.
 */
#ifndef VPN_TEST_UTIL_H
#define VPN_TEST_UTIL_H

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * @brief Creates a fresh temporary directory under $TMPDIR (or /tmp).
 * @param out Receives the path.
 * @param cap Size of out.
 * @return 0 on success, -1 on failure.
 */
static inline int TU_MakeTempDir(char* out, size_t cap)
{
	const char* base = getenv("TMPDIR");

	if (NULL == base || '\0' == base[0])
	{
		base = "/tmp";
	}
	if ((int)cap <= snprintf(out, cap, "%s/vpntest-XXXXXX", base))
	{
		return -1;
	}
	return (NULL == mkdtemp(out)) ? -1 : 0;
}

/**
 * @brief Removes every regular file in a directory, then the directory (not recursive).
 * @param dir Directory path.
 */
static inline void TU_RemoveDir(const char* dir)
{
	DIR* d = opendir(dir);
	struct dirent* ent = NULL;
	char path[1024];

	if (NULL == d)
	{
		return;
	}
	while (NULL != (ent = readdir(d)))
	{
		if ('.' == ent->d_name[0])
		{
			continue;
		}
		snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
		unlink(path);
	}
	closedir(d);
	rmdir(dir);
}

/**
 * @brief Reads a whole file into a NUL-terminated heap buffer.
 * @param path File path.
 * @param len Receives the length (may be NULL).
 * @return The buffer (free() it) or NULL.
 */
static inline char* TU_ReadFile(const char* path, size_t* len)
{
	FILE* f = fopen(path, "rb");
	char* buf = NULL;
	long size = 0;

	if (NULL == f)
	{
		return NULL;
	}
	fseek(f, 0, SEEK_END);
	size = ftell(f);
	fseek(f, 0, SEEK_SET);
	buf = malloc((size_t)size + 1);
	if (NULL != buf && (size_t)size == fread(buf, 1, (size_t)size, f))
	{
		buf[size] = '\0';
		if (NULL != len)
		{
			*len = (size_t)size;
		}
	}
	else
	{
		free(buf);
		buf = NULL;
	}
	fclose(f);
	return buf;
}

/**
 * @brief Writes a string to a file with the given mode.
 * @return 0 on success, -1 on failure.
 */
static inline int TU_WriteFile(const char* path, const char* text, mode_t mode)
{
	FILE* f = fopen(path, "wb");

	if (NULL == f)
	{
		return -1;
	}
	fputs(text, f);
	fclose(f);
	return chmod(path, mode);
}

/**
 * @brief Decodes a hex string into bytes.
 * @param hex Hex digits (even count).
 * @param out Output buffer.
 * @param cap Size of out.
 * @return Number of bytes written, or 0 on a bad string or a too-small buffer.
 */
static inline size_t TU_Hex(const char* hex, unsigned char* out, size_t cap)
{
	size_t n = strlen(hex) / 2;
	size_t i = 0;

	if (n > cap || 0 != strlen(hex) % 2)
	{
		return 0;
	}
	for (i = 0; n > i; ++i)
	{
		unsigned int v = 0;

		if (1 != sscanf(hex + 2 * i, "%2x", &v))
		{
			return 0;
		}
		out[i] = (unsigned char)v;
	}
	return n;
}

#endif /* VPN_TEST_UTIL_H */
