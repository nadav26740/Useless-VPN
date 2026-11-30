#include "vpn/bundle.h"

#include "atomic_file.h"
#include "vpn/crypto.h"
#include "vpn/error.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUNDLE_BEGIN "-----BEGIN USELESS-VPN BUNDLE v1-----"
#define BUNDLE_END "-----END USELESS-VPN BUNDLE v1-----"
#define BUNDLE_KEY_BEGIN "-----BEGIN CLIENT_KEY-----"
#define BUNDLE_KEY_END "-----END CLIENT_KEY-----"
#define BUNDLE_HOSTS_BEGIN "-----BEGIN KNOWN_HOSTS-----"
#define BUNDLE_HOSTS_END "-----END KNOWN_HOSTS-----"
#define BUNDLE_CONF_BEGIN "-----BEGIN CLIENT_CONF-----"
#define BUNDLE_CONF_END "-----END CLIENT_CONF-----"
#define BUNDLE_MARKER_PREFIX "-----"

typedef enum
{
	BUNDLE_ST_START = 0,
	BUNDLE_ST_HEADER,
	BUNDLE_ST_KEY,
	BUNDLE_ST_AFTER_KEY,
	BUNDLE_ST_HOSTS,
	BUNDLE_ST_AFTER_HOSTS,
	BUNDLE_ST_CONF,
	BUNDLE_ST_AFTER_CONF,
	BUNDLE_ST_DONE
} bundle_state_t;

typedef struct
{
	bundle_t* out;
	bundle_state_t state;
	bool have_name;
	bool have_created;
	bool have_key;
	bool have_host;
	size_t conf_cap;
} bundle_parser_t;

/** @brief Appends one client.conf line (with '\n') to the bundle. */
static int BUNDLE_AppendConf(bundle_parser_t* p, const char* line, size_t len);
/** @brief Allocates an empty client.conf text. */
static int BUNDLE_InitConf(bundle_parser_t* p);
/** @brief Handles a "field: value" header line. */
static int BUNDLE_HeaderLine(bundle_parser_t* p, const char* line);
/** @brief Feeds one line (without '\n') to the parser state machine. */
static int BUNDLE_Line(bundle_parser_t* p, char* line, size_t len);
/** @brief Checks the fields needed to serialize. */
static bool BUNDLE_Valid(const bundle_t* bundle);

bool BUNDLE_ValidName(const char* name)
{
	size_t len = 0;
	size_t i = 0;

	if (NULL == name)
	{
		return false;
	}
	len = strlen(name);
	if (0 == len || BUNDLE_NAME_MAX < len)
	{
		return false;
	}
	for (i = 0; len > i; ++i)
	{
		char c = name[i];

		if (!(('a' <= c && 'z' >= c) || ('0' <= c && '9' >= c) || '_' == c || '-' == c))
		{
			return false;
		}
	}
	return true;
}

int BUNDLE_FormatTime(time_t t, char* out, size_t cap)
{
	struct tm tm_utc;

	if (NULL == out || 21 > cap || NULL == gmtime_r(&t, &tm_utc))
	{
		return VPN_EINVAL;
	}
	if (0 == strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tm_utc))
	{
		return VPN_EINVAL;
	}
	return VPN_OK;
}

int BUNDLE_MakeClientConf(const char* server_ip, uint16_t tcp_port, uint16_t udp_port, char** out,
                          size_t* len)
{
	static const char* const TEMPLATE = "[server]\n"
	                                    "ip = %s\n"
	                                    "tcp_port = %u\n"
	                                    "udp_port = %u\n"
	                                    "[tunnel]\n"
	                                    "udp_enabled = true\n"
	                                    "dns_servers =\n"
	                                    "kill_switch = false\n"
	                                    "udp_silent_drop = true\n"
	                                    "rekey_interval_s = 300\n"
	                                    "[logging]\n"
	                                    "level = info\n"
	                                    "file =\n"
	                                    "[paths]\n"
	                                    "client_key = /etc/vpnclient/client_key\n"
	                                    "known_hosts = /etc/vpnclient/known_hosts\n"
	                                    "control_socket = /run/vpnclient/control.sock\n"
	                                    "state_file = /var/lib/vpnclient/state\n";
	char* text = NULL;
	int n = 0;

	if (NULL == server_ip || NULL == out)
	{
		return VPN_EINVAL;
	}
	n = snprintf(NULL, 0, TEMPLATE, server_ip, (unsigned)tcp_port, (unsigned)udp_port);
	text = malloc((size_t)n + 1);
	if (NULL == text)
	{
		return VPN_ENOMEM;
	}
	snprintf(text, (size_t)n + 1, TEMPLATE, server_ip, (unsigned)tcp_port, (unsigned)udp_port);
	*out = text;
	if (NULL != len)
	{
		*len = (size_t)n;
	}
	return VPN_OK;
}

static bool BUNDLE_Valid(const bundle_t* bundle)
{
	struct in_addr addr;
	const char* p = NULL;

	if (!BUNDLE_ValidName(bundle->name) || '\0' == bundle->created[0] ||
	    NULL != strchr(bundle->created, '\n') || 1 != inet_pton(AF_INET, bundle->server_ip, &addr) ||
	    NULL == bundle->client_conf || strlen(bundle->client_conf) != bundle->client_conf_len)
	{
		return false;
	}
	for (p = bundle->client_conf; '\0' != *p;)
	{
		const char* nl = strchr(p, '\n');

		if (0 == strncmp(p, BUNDLE_MARKER_PREFIX, strlen(BUNDLE_MARKER_PREFIX)))
		{
			return false;
		}
		if (NULL == nl)
		{
			break;
		}
		p = nl + 1;
	}
	return true;
}

int BUNDLE_Serialize(const bundle_t* bundle, char** out, size_t* len)
{
	char seed_b64[KEYFILE_B64_KEY_SIZE];
	char host_line[KEYFILE_KNOWN_HOST_LINE_SIZE];
	const char* conf_nl = "";
	size_t cap = 0;
	char* text = NULL;
	int n = 0;

	if (NULL == bundle || NULL == out || NULL == len || !BUNDLE_Valid(bundle))
	{
		return VPN_EINVAL;
	}
	if (0 < bundle->client_conf_len && '\n' != bundle->client_conf[bundle->client_conf_len - 1])
	{
		conf_nl = "\n";
	}
	(void)KEYFILE_Base64Encode(bundle->seed, KEYFILE_SEED_SIZE, seed_b64, sizeof(seed_b64));
	(void)KEYFILE_FormatKnownHostLine(bundle->server_ip, bundle->server_pub, host_line,
	                                  sizeof(host_line));
	cap = 512 + bundle->client_conf_len;
	text = malloc(cap);
	if (NULL == text)
	{
		CRYPTO_Zeroize(seed_b64, sizeof(seed_b64));
		return VPN_ENOMEM;
	}
	n = snprintf(text, cap,
	             BUNDLE_BEGIN "\nname: %s\ncreated: %s\n" BUNDLE_KEY_BEGIN "\n%s\n" BUNDLE_KEY_END
	                          "\n" BUNDLE_HOSTS_BEGIN "\n%s\n" BUNDLE_HOSTS_END
	                          "\n" BUNDLE_CONF_BEGIN "\n%s%s" BUNDLE_CONF_END "\n" BUNDLE_END "\n",
	             bundle->name, bundle->created, seed_b64, host_line, bundle->client_conf, conf_nl);
	CRYPTO_Zeroize(seed_b64, sizeof(seed_b64));
	if (0 > n || (size_t)n >= cap)
	{
		BUNDLE_FreeText(text, cap);
		return VPN_EINVAL;
	}
	*out = text;
	*len = (size_t)n;
	return VPN_OK;
}

void BUNDLE_FreeText(char* text, size_t len)
{
	if (NULL != text)
	{
		CRYPTO_Zeroize(text, len);
		free(text);
	}
}

static int BUNDLE_AppendConf(bundle_parser_t* p, const char* line, size_t len)
{
	bundle_t* b = p->out;

	if (b->client_conf_len + len + 2 > p->conf_cap)
	{
		size_t cap = (0 == p->conf_cap) ? 1024 : p->conf_cap * 2;
		char* grown = NULL;

		while (b->client_conf_len + len + 2 > cap)
		{
			cap *= 2;
		}
		grown = realloc(b->client_conf, cap);
		if (NULL == grown)
		{
			return VPN_ENOMEM;
		}
		b->client_conf = grown;
		p->conf_cap = cap;
	}
	memcpy(b->client_conf + b->client_conf_len, line, len);
	b->client_conf_len += len;
	b->client_conf[b->client_conf_len++] = '\n';
	b->client_conf[b->client_conf_len] = '\0';
	return VPN_OK;
}

static int BUNDLE_InitConf(bundle_parser_t* p)
{
	p->out->client_conf = malloc(1024);
	if (NULL == p->out->client_conf)
	{
		return VPN_ENOMEM;
	}
	p->conf_cap = 1024;
	p->out->client_conf[0] = '\0';
	p->out->client_conf_len = 0;
	return VPN_OK;
}

static int BUNDLE_HeaderLine(bundle_parser_t* p, const char* line)
{
	const char* colon = strchr(line, ':');
	const char* value = NULL;

	if (NULL == colon || ' ' != colon[1] || '\0' == colon[2])
	{
		return VPN_EPROTO;
	}
	value = colon + 2;
	if (4 == colon - line && 0 == strncmp(line, "name:", 5))
	{
		if (p->have_name || !BUNDLE_ValidName(value))
		{
			return VPN_EPROTO;
		}
		strcpy(p->out->name, value);
		p->have_name = true;
		return VPN_OK;
	}
	if (7 == colon - line && 0 == strncmp(line, "created:", 8))
	{
		if (p->have_created || BUNDLE_CREATED_SIZE <= strlen(value))
		{
			return VPN_EPROTO;
		}
		strcpy(p->out->created, value);
		p->have_created = true;
		return VPN_OK;
	}
	return VPN_EPROTO;
}

static int BUNDLE_Line(bundle_parser_t* p, char* line, size_t len)
{
	bool marker = 0 == strncmp(line, BUNDLE_MARKER_PREFIX, strlen(BUNDLE_MARKER_PREFIX));

	switch (p->state)
	{
	case BUNDLE_ST_START:
		if (0 != strcmp(line, BUNDLE_BEGIN))
		{
			return VPN_EPROTO;
		}
		p->state = BUNDLE_ST_HEADER;
		return VPN_OK;
	case BUNDLE_ST_HEADER:
		if (0 == strcmp(line, BUNDLE_KEY_BEGIN))
		{
			if (!p->have_name || !p->have_created)
			{
				return VPN_EPROTO;
			}
			p->state = BUNDLE_ST_KEY;
			return VPN_OK;
		}
		return marker ? VPN_EPROTO : BUNDLE_HeaderLine(p, line);
	case BUNDLE_ST_KEY:
		if (0 == strcmp(line, BUNDLE_KEY_END))
		{
			if (!p->have_key)
			{
				return VPN_EPROTO;
			}
			p->state = BUNDLE_ST_AFTER_KEY;
			return VPN_OK;
		}
		if (marker || p->have_key || VPN_OK != KEYFILE_DecodeKey(line, p->out->seed))
		{
			return VPN_EPROTO;
		}
		p->have_key = true;
		return VPN_OK;
	case BUNDLE_ST_AFTER_KEY:
		if (0 != strcmp(line, BUNDLE_HOSTS_BEGIN))
		{
			return VPN_EPROTO;
		}
		p->state = BUNDLE_ST_HOSTS;
		return VPN_OK;
	case BUNDLE_ST_HOSTS:
		if (0 == strcmp(line, BUNDLE_HOSTS_END))
		{
			if (!p->have_host)
			{
				return VPN_EPROTO;
			}
			p->state = BUNDLE_ST_AFTER_HOSTS;
			return VPN_OK;
		}
		{
			known_host_t entry;

			if (marker || p->have_host || VPN_OK != KEYFILE_ParseKnownHostLine(line, &entry))
			{
				return VPN_EPROTO;
			}
			strcpy(p->out->server_ip, entry.ip);
			memcpy(p->out->server_pub, entry.pub, KEYFILE_PUB_SIZE);
			p->have_host = true;
		}
		return VPN_OK;
	case BUNDLE_ST_AFTER_HOSTS:
		if (0 != strcmp(line, BUNDLE_CONF_BEGIN))
		{
			return VPN_EPROTO;
		}
		p->state = BUNDLE_ST_CONF;
		return BUNDLE_InitConf(p);
	case BUNDLE_ST_CONF:
		if (0 == strcmp(line, BUNDLE_CONF_END))
		{
			p->state = BUNDLE_ST_AFTER_CONF;
			return VPN_OK;
		}
		return marker ? VPN_EPROTO : BUNDLE_AppendConf(p, line, len);
	case BUNDLE_ST_AFTER_CONF:
		if (0 != strcmp(line, BUNDLE_END))
		{
			return VPN_EPROTO;
		}
		p->state = BUNDLE_ST_DONE;
		return VPN_OK;
	case BUNDLE_ST_DONE:
	default:
		return ('\0' == line[0]) ? VPN_OK : VPN_EPROTO;
	}
}

int BUNDLE_Parse(const char* text, size_t len, bundle_t* out)
{
	bundle_parser_t p;
	char line[BUNDLE_MAX_FILE_SIZE];
	size_t pos = 0;
	int rc = VPN_OK;

	if (NULL == text || NULL == out)
	{
		return VPN_EINVAL;
	}
	memset(out, 0, sizeof(*out));
	memset(&p, 0, sizeof(p));
	p.out = out;
	if (BUNDLE_MAX_FILE_SIZE < len)
	{
		return VPN_EPROTO;
	}
	while (pos < len && VPN_OK == rc)
	{
		const char* nl = memchr(text + pos, '\n', len - pos);
		size_t end = (NULL == nl) ? len : (size_t)(nl - text);
		size_t n = end - pos;

		memcpy(line, text + pos, n);
		if (0 < n && '\r' == line[n - 1])
		{
			--n;
		}
		line[n] = '\0';
		rc = (n == strlen(line)) ? BUNDLE_Line(&p, line, n) : VPN_EPROTO;
		pos = end + 1;
	}
	if (VPN_OK == rc && BUNDLE_ST_DONE != p.state)
	{
		rc = VPN_EPROTO;
	}
	CRYPTO_Zeroize(line, sizeof(line));
	if (VPN_OK != rc)
	{
		BUNDLE_Clear(out);
	}
	return rc;
}

int BUNDLE_Save(const bundle_t* bundle, const char* path)
{
	char* text = NULL;
	size_t len = 0;
	int rc = VPN_OK;

	if (NULL == path)
	{
		return VPN_EINVAL;
	}
	rc = BUNDLE_Serialize(bundle, &text, &len);
	if (VPN_OK != rc)
	{
		return rc;
	}
	rc = ATOMIC_WriteFile(path, text, len, 0600);
	BUNDLE_FreeText(text, len);
	return rc;
}

int BUNDLE_Load(const char* path, bundle_t* out)
{
	char* text = NULL;
	size_t len = 0;
	int rc = VPN_OK;

	if (NULL == path || NULL == out)
	{
		return VPN_EINVAL;
	}
	memset(out, 0, sizeof(*out));
	rc = ATOMIC_ReadFile(path, BUNDLE_MAX_FILE_SIZE, &text, &len);
	if (VPN_OK != rc)
	{
		return rc;
	}
	rc = BUNDLE_Parse(text, len, out);
	BUNDLE_FreeText(text, len);
	return rc;
}

void BUNDLE_Clear(bundle_t* bundle)
{
	if (NULL == bundle)
	{
		return;
	}
	CRYPTO_Zeroize(bundle->seed, sizeof(bundle->seed));
	free(bundle->client_conf);
	memset(bundle, 0, sizeof(*bundle));
}
