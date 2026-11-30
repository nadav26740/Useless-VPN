#include "test_main.h"
#include "test_util.h"
#include "vpn/bundle.h"
#include "vpn/crypto.h"
#include "vpn/error.h"

static int make_bundle(bundle_t* b)
{
	uint8_t host_seed[32];

	memset(b, 0, sizeof(*b));
	strcpy(b->name, "alice");
	if (VPN_OK != BUNDLE_FormatTime((time_t)1764521520, b->created, sizeof(b->created)))
	{
		return -1;
	}
	memset(b->seed, 0x21, sizeof(b->seed));
	memset(host_seed, 0x99, sizeof(host_seed));
	KEYFILE_PublicFromSeed(host_seed, b->server_pub);
	strcpy(b->server_ip, "203.0.113.10");
	return BUNDLE_MakeClientConf("203.0.113.10", 443, 52550, &b->client_conf, &b->client_conf_len);
}

static char* serialize(const bundle_t* b, size_t* len)
{
	char* text = NULL;

	if (VPN_OK != BUNDLE_Serialize(b, &text, len))
	{
		return NULL;
	}
	return text;
}

TEST(round_trip)
{
	bundle_t b;
	bundle_t back;
	char* text = NULL;
	size_t len = 0;

	ASSERT_EQ_INT(VPN_OK, CRYPTO_Init());
	ASSERT_EQ_INT(VPN_OK, make_bundle(&b));
	ASSERT_TRUE(0 == strcmp("2025-11-30T16:52:00Z", b.created));
	text = serialize(&b, &len);
	ASSERT_TRUE(NULL != text);
	{
		const char* head = "-----BEGIN USELESS-VPN BUNDLE v1-----\nname: alice\n"
		                   "created: 2025-11-30T16:52:00Z\n-----BEGIN CLIENT_KEY-----\n";

		ASSERT_EQ_INT(0, strncmp(head, text, strlen(head)));
	}
	ASSERT_TRUE(NULL != strstr(text, "-----BEGIN KNOWN_HOSTS-----\n203.0.113.10 ed25519 "));
	ASSERT_TRUE(NULL != strstr(text, "-----BEGIN CLIENT_CONF-----\n[server]\nip = 203.0.113.10\n"
	                                 "tcp_port = 443\nudp_port = 52550\n[tunnel]\n"));
	ASSERT_TRUE(NULL != strstr(text, "state_file = /var/lib/vpnclient/state\n"
	                                 "-----END CLIENT_CONF-----\n-----END USELESS-VPN BUNDLE v1-----\n"));
	ASSERT_EQ_INT(VPN_OK, BUNDLE_Parse(text, len, &back));
	ASSERT_TRUE(0 == strcmp("alice", back.name));
	ASSERT_TRUE(0 == strcmp(b.created, back.created));
	ASSERT_MEM_EQ(b.seed, back.seed, 32);
	ASSERT_TRUE(0 == strcmp("203.0.113.10", back.server_ip));
	ASSERT_MEM_EQ(b.server_pub, back.server_pub, 32);
	ASSERT_EQ_INT(b.client_conf_len, back.client_conf_len);
	ASSERT_TRUE(0 == strcmp(b.client_conf, back.client_conf));
	BUNDLE_FreeText(text, len);
	BUNDLE_Clear(&back);
	BUNDLE_Clear(&b);
}

static int parse_modified(const char* from, const char* to)
{
	bundle_t b;
	bundle_t back;
	char* text = NULL;
	char* edited = NULL;
	char* at = NULL;
	size_t len = 0;
	int rc = 0;

	make_bundle(&b);
	text = serialize(&b, &len);
	at = strstr(text, from);
	if (NULL == at)
	{
		rc = -100;
	}
	else
	{
		size_t head = (size_t)(at - text);

		edited = malloc(len + strlen(to) + 1);
		memcpy(edited, text, head);
		strcpy(edited + head, to);
		strcat(edited, at + strlen(from));
		rc = BUNDLE_Parse(edited, strlen(edited), &back);
		BUNDLE_Clear(&back);
		free(edited);
	}
	BUNDLE_FreeText(text, len);
	BUNDLE_Clear(&b);
	return rc;
}

TEST(marker_order_enforced)
{
	/* KNOWN_HOSTS before CLIENT_KEY */
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("-----BEGIN CLIENT_KEY-----", "-----BEGIN KNOWN_HOSTS-----"));
	/* missing end marker of the bundle */
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("-----END USELESS-VPN BUNDLE v1-----\n", ""));
	/* missing begin marker */
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("-----BEGIN USELESS-VPN BUNDLE v1-----\n", ""));
	/* CLIENT_CONF end marker missing: the bundle end shows up inside the conf */
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("-----END CLIENT_CONF-----\n", ""));
	/* trailing junk after the end */
	ASSERT_EQ_INT(VPN_EPROTO,
	              parse_modified("-----END USELESS-VPN BUNDLE v1-----\n",
	                             "-----END USELESS-VPN BUNDLE v1-----\njunk\n"));
	/* trailing blank lines are fine */
	ASSERT_EQ_INT(VPN_OK, parse_modified("-----END USELESS-VPN BUNDLE v1-----\n",
	                                     "-----END USELESS-VPN BUNDLE v1-----\n\n\n"));
}

TEST(header_fields)
{
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("name: alice\n", "name: alice\ncolor: blue\n"));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("name: alice\n", ""));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("name: alice\n", "name: alice\nname: bob\n"));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("name: alice\n", "name: Alice\n"));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("name: alice\n", "name:alice\n"));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("created: ", "created:  \n"));
}

TEST(bad_sections)
{
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("-----BEGIN CLIENT_KEY-----\n",
	                                         "-----BEGIN CLIENT_KEY-----\nZm9v\n"));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("203.0.113.10 ed25519", "203.0.113.999 ed25519"));
	ASSERT_EQ_INT(VPN_EPROTO, parse_modified("[server]\n", "-----X-----\n"));
}

TEST(serialize_validation)
{
	bundle_t b;
	char* text = NULL;
	size_t len = 0;

	ASSERT_EQ_INT(VPN_OK, make_bundle(&b));
	strcpy(b.name, "bad name");
	ASSERT_EQ_INT(VPN_EINVAL, BUNDLE_Serialize(&b, &text, &len));
	strcpy(b.name, "alice");
	strcpy(b.server_ip, "host");
	ASSERT_EQ_INT(VPN_EINVAL, BUNDLE_Serialize(&b, &text, &len));
	BUNDLE_Clear(&b);
}

TEST(names)
{
	ASSERT_TRUE(BUNDLE_ValidName("alice"));
	ASSERT_TRUE(BUNDLE_ValidName("a_b-9"));
	ASSERT_TRUE(BUNDLE_ValidName("abcdefghijklmnopqrstuvwxyz012345"));
	ASSERT_TRUE(!BUNDLE_ValidName("abcdefghijklmnopqrstuvwxyz0123456"));
	ASSERT_TRUE(!BUNDLE_ValidName(""));
	ASSERT_TRUE(!BUNDLE_ValidName("Alice"));
	ASSERT_TRUE(!BUNDLE_ValidName("a.b"));
	ASSERT_TRUE(!BUNDLE_ValidName(NULL));
}

TEST(save_is_0600_and_loads)
{
	char dir[256];
	char path[300];
	bundle_t b;
	bundle_t back;
	struct stat st;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/alice.bundle", dir);
	ASSERT_EQ_INT(VPN_OK, make_bundle(&b));
	ASSERT_EQ_INT(VPN_OK, BUNDLE_Save(&b, path));
	ASSERT_EQ_INT(0, stat(path, &st));
	ASSERT_EQ_INT(0600, st.st_mode & 07777);
	ASSERT_EQ_INT(VPN_OK, BUNDLE_Load(path, &back));
	ASSERT_MEM_EQ(b.seed, back.seed, 32);
	BUNDLE_Clear(&back);
	ASSERT_EQ_INT(VPN_EIO, BUNDLE_Load("/nonexistent/x.bundle", &back));
	BUNDLE_Clear(&back);
	BUNDLE_Clear(&b);
	TU_RemoveDir(dir);
}
