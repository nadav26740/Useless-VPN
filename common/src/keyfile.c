#include "vpn/keyfile.h"

#include "atomic_file.h"
#include "vpn/error.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KEYFILE_MAX_SEED_FILE 4096
#define KEYFILE_MAX_KNOWN_HOSTS (1024 * 1024)

/** @brief True for space, tab or CR. */
static bool KEYFILE_IsSpace(char c);
/** @brief Trims a mutable string in place and returns the trimmed start. */
static char* KEYFILE_Trim(char* s);
/** @brief Parses a dotted-quad IPv4. */
static bool KEYFILE_ParseIp(const char* ip, struct in_addr* out);

static bool KEYFILE_IsSpace(char c)
{
	return ' ' == c || '\t' == c || '\r' == c || '\n' == c;
}

static char* KEYFILE_Trim(char* s)
{
	size_t len = 0;

	while (KEYFILE_IsSpace(*s))
	{
		++s;
	}
	len = strlen(s);
	while (0 < len && KEYFILE_IsSpace(s[len - 1]))
	{
		s[--len] = '\0';
	}
	return s;
}

static bool KEYFILE_ParseIp(const char* ip, struct in_addr* out)
{
	return NULL != ip && 1 == inet_pton(AF_INET, ip, out);
}

int KEYFILE_Base64Encode(const uint8_t* in, size_t len, char* out, size_t cap)
{
	if ((NULL == in && 0 != len) || NULL == out ||
	    sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL) > cap)
	{
		return VPN_EINVAL;
	}
	sodium_bin2base64(out, cap, in, len, sodium_base64_VARIANT_ORIGINAL);
	return VPN_OK;
}

int KEYFILE_Base64Decode(const char* in, size_t in_len, uint8_t* out, size_t cap, size_t* out_len)
{
	const char* end = NULL;

	if (NULL == in || NULL == out || NULL == out_len)
	{
		return VPN_EINVAL;
	}
	if (0 != sodium_base642bin(out, cap, in, in_len, NULL, out_len, &end,
	                           sodium_base64_VARIANT_ORIGINAL) ||
	    end != in + in_len)
	{
		return VPN_EPROTO;
	}
	return VPN_OK;
}

int KEYFILE_DecodeKey(const char* b64, uint8_t* key)
{
	uint8_t tmp[KEYFILE_PUB_SIZE + 3];
	size_t n = 0;
	int rc = VPN_OK;

	if (NULL == b64 || NULL == key)
	{
		return VPN_EINVAL;
	}
	rc = KEYFILE_Base64Decode(b64, strlen(b64), tmp, sizeof(tmp), &n);
	if (VPN_OK == rc && KEYFILE_PUB_SIZE != n)
	{
		rc = VPN_EPROTO;
	}
	if (VPN_OK == rc)
	{
		memcpy(key, tmp, KEYFILE_PUB_SIZE);
	}
	sodium_memzero(tmp, sizeof(tmp));
	return rc;
}

int KEYFILE_LoadSeed(const char* path, uid_t expected_owner, uint8_t* seed)
{
	char buf[KEYFILE_MAX_SEED_FILE + 1];
	struct stat st;
	ssize_t n = 0;
	size_t have = 0;
	char* line = NULL;
	char* save = NULL;
	bool got = false;
	int rc = VPN_OK;
	int fd = -1;

	if (NULL == path || NULL == seed)
	{
		return VPN_EINVAL;
	}
	sodium_memzero(seed, KEYFILE_SEED_SIZE);
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (0 > fd)
	{
		return VPN_EIO;
	}
	if (0 != fstat(fd, &st))
	{
		close(fd);
		return VPN_EIO;
	}
	if (!S_ISREG(st.st_mode) || 0600 != (st.st_mode & 07777) || expected_owner != st.st_uid)
	{
		close(fd);
		return VPN_EINVAL;
	}
	while (KEYFILE_MAX_SEED_FILE > have)
	{
		n = read(fd, buf + have, KEYFILE_MAX_SEED_FILE - have);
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
	if (0 > n || KEYFILE_MAX_SEED_FILE <= have)
	{
		sodium_memzero(buf, sizeof(buf));
		return (0 > n) ? VPN_EIO : VPN_EPROTO;
	}
	buf[have] = '\0';
	for (line = strtok_r(buf, "\n", &save); NULL != line && VPN_OK == rc;
	     line = strtok_r(NULL, "\n", &save))
	{
		char* t = KEYFILE_Trim(line);

		if ('\0' == *t || '#' == *t)
		{
			continue;
		}
		if (got)
		{
			rc = VPN_EPROTO;
			break;
		}
		rc = KEYFILE_DecodeKey(t, seed);
		got = true;
	}
	if (VPN_OK == rc && !got)
	{
		rc = VPN_EPROTO;
	}
	if (VPN_OK != rc)
	{
		sodium_memzero(seed, KEYFILE_SEED_SIZE);
	}
	sodium_memzero(buf, sizeof(buf));
	return rc;
}

int KEYFILE_SaveSeed(const char* path, const uint8_t* seed, bool overwrite)
{
	char line[KEYFILE_B64_KEY_SIZE + 1];
	size_t len = 0;
	size_t done = 0;
	int rc = VPN_OK;
	int fd = -1;

	if (NULL == path || NULL == seed)
	{
		return VPN_EINVAL;
	}
	(void)KEYFILE_Base64Encode(seed, KEYFILE_SEED_SIZE, line, sizeof(line));
	len = strlen(line);
	line[len++] = '\n';
	if (overwrite)
	{
		rc = ATOMIC_WriteFile(path, line, len, 0600);
		sodium_memzero(line, sizeof(line));
		return rc;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (0 > fd)
	{
		sodium_memzero(line, sizeof(line));
		return (EEXIST == errno) ? VPN_EBUSY : VPN_EIO;
	}
	if (0 != fchmod(fd, 0600))
	{
		rc = VPN_EIO;
	}
	while (VPN_OK == rc && done < len)
	{
		ssize_t n = write(fd, line + done, len - done);

		if (0 > n && EINTR == errno)
		{
			continue;
		}
		if (0 > n)
		{
			rc = VPN_EIO;
			break;
		}
		done += (size_t)n;
	}
	if (VPN_OK == rc && 0 != fsync(fd))
	{
		rc = VPN_EIO;
	}
	if (0 != close(fd) && VPN_OK == rc)
	{
		rc = VPN_EIO;
	}
	if (VPN_OK != rc)
	{
		unlink(path);
	}
	sodium_memzero(line, sizeof(line));
	return rc;
}

int KEYFILE_PublicFromSeed(const uint8_t* seed, uint8_t* pub)
{
	uint8_t secret[crypto_sign_SECRETKEYBYTES];
	int rc = VPN_OK;

	if (NULL == seed || NULL == pub)
	{
		return VPN_EINVAL;
	}
	if (0 != crypto_sign_seed_keypair(pub, secret, seed))
	{
		rc = VPN_ECRYPTO;
	}
	sodium_memzero(secret, sizeof(secret));
	return rc;
}

int KEYFILE_Fingerprint(const uint8_t* pub, char* out, size_t cap)
{
	uint8_t hash[crypto_hash_sha256_BYTES];
	const size_t prefix = 7;

	if (NULL == pub || NULL == out || KEYFILE_FINGERPRINT_SIZE > cap)
	{
		return VPN_EINVAL;
	}
	crypto_hash_sha256(hash, pub, KEYFILE_PUB_SIZE);
	memcpy(out, "SHA256:", prefix);
	sodium_bin2base64(out + prefix, cap - prefix, hash, sizeof(hash),
	                  sodium_base64_VARIANT_ORIGINAL_NO_PADDING);
	return VPN_OK;
}

int KEYFILE_FormatPublic(const uint8_t* pub, char* out, size_t cap)
{
	const size_t prefix = sizeof(KEYFILE_KEY_TYPE);

	if (NULL == pub || NULL == out || KEYFILE_PUBLIC_TEXT_SIZE > cap)
	{
		return VPN_EINVAL;
	}
	memcpy(out, KEYFILE_KEY_TYPE " ", prefix);
	return KEYFILE_Base64Encode(pub, KEYFILE_PUB_SIZE, out + prefix, cap - prefix);
}

int KEYFILE_ParseKnownHostLine(const char* line, known_host_t* out)
{
	char buf[256];
	char* t = NULL;
	char* save = NULL;
	char* ip = NULL;
	char* type = NULL;
	char* key = NULL;
	struct in_addr addr;

	if (NULL == line || NULL == out)
	{
		return VPN_EINVAL;
	}
	if (sizeof(buf) <= strlen(line))
	{
		return VPN_EPROTO;
	}
	strcpy(buf, line);
	t = KEYFILE_Trim(buf);
	if ('\0' == *t || '#' == *t)
	{
		return VPN_EAGAIN;
	}
	ip = strtok_r(t, " \t", &save);
	type = strtok_r(NULL, " \t", &save);
	key = strtok_r(NULL, " \t", &save);
	if (NULL == ip || NULL == type || NULL == key || NULL != strtok_r(NULL, " \t", &save))
	{
		return VPN_EPROTO;
	}
	if (!KEYFILE_ParseIp(ip, &addr) || 0 != strcmp(type, KEYFILE_KEY_TYPE))
	{
		return VPN_EPROTO;
	}
	if (VPN_OK != KEYFILE_DecodeKey(key, out->pub))
	{
		return VPN_EPROTO;
	}
	inet_ntop(AF_INET, &addr, out->ip, sizeof(out->ip));
	return VPN_OK;
}

int KEYFILE_FormatKnownHostLine(const char* ip, const uint8_t* pub, char* out, size_t cap)
{
	char key[KEYFILE_PUBLIC_TEXT_SIZE];
	struct in_addr addr;
	char canon[KEYFILE_IP_SIZE];

	if (NULL == pub || NULL == out || !KEYFILE_ParseIp(ip, &addr))
	{
		return VPN_EINVAL;
	}
	inet_ntop(AF_INET, &addr, canon, sizeof(canon));
	(void)KEYFILE_FormatPublic(pub, key, sizeof(key));
	if ((int)cap <= snprintf(out, cap, "%s %s", canon, key))
	{
		return VPN_EINVAL;
	}
	return VPN_OK;
}

int KEYFILE_FindKnownHost(const char* path, const char* ip, uint8_t* pub, bool* found)
{
	struct in_addr want;
	char* text = NULL;
	char* line = NULL;
	char* save = NULL;
	int rc = VPN_OK;

	if (NULL == path || NULL == pub || NULL == found || !KEYFILE_ParseIp(ip, &want))
	{
		return VPN_EINVAL;
	}
	*found = false;
	if (0 != access(path, F_OK) && ENOENT == errno)
	{
		return VPN_OK;
	}
	rc = ATOMIC_ReadFile(path, KEYFILE_MAX_KNOWN_HOSTS, &text, NULL);
	if (VPN_OK != rc)
	{
		return rc;
	}
	for (line = strtok_r(text, "\n", &save); NULL != line; line = strtok_r(NULL, "\n", &save))
	{
		known_host_t entry;
		struct in_addr have;
		int lrc = KEYFILE_ParseKnownHostLine(line, &entry);

		if (VPN_EAGAIN == lrc)
		{
			continue;
		}
		if (VPN_OK != lrc)
		{
			rc = VPN_EPROTO;
			break;
		}
		(void)KEYFILE_ParseIp(entry.ip, &have);
		if (have.s_addr == want.s_addr && !*found)
		{
			memcpy(pub, entry.pub, KEYFILE_PUB_SIZE);
			*found = true;
		}
	}
	free(text);
	if (VPN_OK != rc)
	{
		*found = false;
	}
	return rc;
}

int KEYFILE_PutKnownHost(const char* path, const char* ip, const uint8_t* pub)
{
	char new_line[KEYFILE_KNOWN_HOST_LINE_SIZE];
	struct in_addr want;
	struct stat st;
	mode_t mode = 0644;
	char* text = NULL;
	size_t text_len = 0;
	char* out = NULL;
	size_t out_len = 0;
	size_t pos = 0;
	bool replaced = false;
	int rc = VPN_OK;

	if (NULL == path || NULL == pub || !KEYFILE_ParseIp(ip, &want))
	{
		return VPN_EINVAL;
	}
	(void)KEYFILE_FormatKnownHostLine(ip, pub, new_line, sizeof(new_line));
	if (0 == stat(path, &st))
	{
		mode = st.st_mode & 07777;
		rc = ATOMIC_ReadFile(path, KEYFILE_MAX_KNOWN_HOSTS, &text, &text_len);
		if (VPN_OK != rc)
		{
			return rc;
		}
	}
	else if (ENOENT != errno)
	{
		return VPN_EIO;
	}
	out = malloc(text_len + 2 * sizeof(new_line) + 2);
	if (NULL == out)
	{
		free(text);
		return VPN_ENOMEM;
	}
	while (pos < text_len)
	{
		const char* nl = memchr(text + pos, '\n', text_len - pos);
		size_t end = (NULL == nl) ? text_len : (size_t)(nl - text);
		char line[300];
		known_host_t entry;
		int lrc = VPN_EPROTO;

		if (sizeof(line) > end - pos)
		{
			memcpy(line, text + pos, end - pos);
			line[end - pos] = '\0';
			lrc = KEYFILE_ParseKnownHostLine(line, &entry);
		}
		if (VPN_OK != lrc && VPN_EAGAIN != lrc)
		{
			rc = VPN_EPROTO;
			break;
		}
		if (VPN_OK == lrc)
		{
			struct in_addr have;

			(void)KEYFILE_ParseIp(entry.ip, &have);
			if (have.s_addr == want.s_addr)
			{
				if (!replaced)
				{
					memcpy(out + out_len, new_line, strlen(new_line));
					out_len += strlen(new_line);
					out[out_len++] = '\n';
					replaced = true;
				}
				pos = end + 1;
				continue;
			}
		}
		memcpy(out + out_len, text + pos, end - pos);
		out_len += end - pos;
		out[out_len++] = '\n';
		pos = end + 1;
	}
	if (VPN_OK == rc && !replaced)
	{
		memcpy(out + out_len, new_line, strlen(new_line));
		out_len += strlen(new_line);
		out[out_len++] = '\n';
	}
	if (VPN_OK == rc)
	{
		rc = ATOMIC_WriteFile(path, out, out_len, mode);
	}
	free(out);
	free(text);
	return rc;
}
