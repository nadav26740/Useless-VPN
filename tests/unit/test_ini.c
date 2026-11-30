#include "test_main.h"
#include "test_util.h"
#include "vpn/error.h"
#include "vpn/ini.h"

static const char* const SAMPLE =
	"; vpn-client configuration\n"
	"[server]\n"
	"ip = 203.0.113.10\n"
	"tcp_port = 443\n"
	"udp_port = 52550\n"
	"\n"
	"[tunnel]\n"
	"udp_enabled = true\n"
	"dns_servers =                   ; comma separated IPv4 list\n"
	"kill_switch = false\n"
	"rekey_interval_s = 300            ; client-only\n"
	"\n"
	"# hash comment\n"
	"[logging]\n"
	"level = info                    ; error | warn | info | debug\n"
	"file =\n";

static ini_doc_t* parse(const char* text)
{
	ini_doc_t* doc = NULL;
	int line = 0;

	if (VPN_OK != INI_Parse(text, strlen(text), &doc, &line))
	{
		return NULL;
	}
	return doc;
}

static char* render(const ini_doc_t* doc)
{
	char* out = NULL;

	INI_Serialize(doc, &out, NULL);
	return out;
}

TEST(comments_trimming_and_values)
{
	ini_doc_t* doc = parse(SAMPLE);
	char* out = NULL;

	ASSERT_TRUE(NULL != doc);
	ASSERT_TRUE(0 == strcmp("203.0.113.10", INI_Get(doc, "server", "ip")));
	ASSERT_TRUE(0 == strcmp("", INI_Get(doc, "tunnel", "dns_servers")));
	ASSERT_TRUE(0 == strcmp("300", INI_Get(doc, "tunnel", "rekey_interval_s")));
	ASSERT_TRUE(0 == strcmp("info", INI_Get(doc, "logging", "level")));
	ASSERT_TRUE(0 == strcmp("", INI_Get(doc, "logging", "file")));
	ASSERT_TRUE(NULL == INI_Get(doc, "logging", "missing"));
	ASSERT_TRUE(NULL == INI_Get(doc, "nope", "ip"));
	ASSERT_TRUE(INI_HasSection(doc, "tunnel"));
	ASSERT_TRUE(!INI_HasSection(doc, "paths"));
	out = render(doc);
	ASSERT_TRUE(0 == strcmp(SAMPLE, out));
	free(out);
	INI_Destroy(doc);
}

TEST(whitespace_and_inline_comment_rules)
{
	ini_doc_t* doc = parse("[ a ]\n  k1   =   v 1  \t\nk2=x;y\nk3 = x ;y\nk4 = x#y\nk5 = x\t#y\n"
	                       "k6 = ;only comment\n");

	ASSERT_TRUE(NULL != doc);
	ASSERT_TRUE(0 == strcmp("v 1", INI_Get(doc, "a", "k1")));
	ASSERT_TRUE(0 == strcmp("x;y", INI_Get(doc, "a", "k2")));
	ASSERT_TRUE(0 == strcmp("x", INI_Get(doc, "a", "k3")));
	ASSERT_TRUE(0 == strcmp("x#y", INI_Get(doc, "a", "k4")));
	ASSERT_TRUE(0 == strcmp("x", INI_Get(doc, "a", "k5")));
	ASSERT_TRUE(0 == strcmp("", INI_Get(doc, "a", "k6")));
	INI_Destroy(doc);
}

TEST(booleans)
{
	bool b = false;

	ASSERT_EQ_INT(VPN_OK, INI_ParseBool("true", &b));
	ASSERT_TRUE(b);
	ASSERT_EQ_INT(VPN_OK, INI_ParseBool("off", &b));
	ASSERT_TRUE(!b);
	ASSERT_EQ_INT(VPN_OK, INI_ParseBool("on", &b));
	ASSERT_TRUE(b);
	ASSERT_EQ_INT(VPN_OK, INI_ParseBool("0", &b));
	ASSERT_TRUE(!b);
	ASSERT_EQ_INT(VPN_OK, INI_ParseBool("1", &b));
	ASSERT_TRUE(b);
	ASSERT_EQ_INT(VPN_OK, INI_ParseBool("false", &b));
	ASSERT_TRUE(!b);
	ASSERT_EQ_INT(VPN_EINVAL, INI_ParseBool("yes", &b));
	ASSERT_EQ_INT(VPN_EINVAL, INI_ParseBool("TRUE", &b));
	ASSERT_EQ_INT(VPN_EINVAL, INI_ParseBool("", &b));
}

TEST(duplicates_and_syntax_errors)
{
	ini_doc_t* doc = NULL;
	int line = 0;
	const char* dup_key = "[a]\nx = 1\n\ny = 2\nx = 3\n";
	const char* dup_section = "[a]\nx = 1\n[b]\n[a]\n";
	const char* before_section = "x = 1\n[a]\n";
	const char* no_equals = "[a]\njust words\n";
	const char* bad_header = "[a]\n[b\n";
	const char* junk_after_header = "[a] junk\n";
	const char* bad_key = "[a]\nbad key = 1\n";

	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(dup_key, strlen(dup_key), &doc, &line));
	ASSERT_EQ_INT(5, line);
	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(dup_section, strlen(dup_section), &doc, &line));
	ASSERT_EQ_INT(4, line);
	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(before_section, strlen(before_section), &doc, &line));
	ASSERT_EQ_INT(1, line);
	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(no_equals, strlen(no_equals), &doc, &line));
	ASSERT_EQ_INT(2, line);
	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(bad_header, strlen(bad_header), &doc, &line));
	ASSERT_EQ_INT(2, line);
	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(junk_after_header, strlen(junk_after_header), &doc, &line));
	ASSERT_EQ_INT(VPN_EPROTO, INI_Parse(bad_key, strlen(bad_key), &doc, &line));
	/* the same key in two sections is fine */
	doc = parse("[a]\nx = 1\n[b]\nx = 2\n");
	ASSERT_TRUE(NULL != doc);
	ASSERT_TRUE(0 == strcmp("2", INI_Get(doc, "b", "x")));
	INI_Destroy(doc);
}

typedef struct
{
	int count;
	int unknown;
} visit_t;

static int visit(void* ctx, const char* section, const char* key, const char* value, int line_no)
{
	visit_t* v = ctx;

	(void)value;
	(void)line_no;
	++v->count;
	if (0 != strcmp(section, "server") || (0 != strcmp(key, "ip") && 0 != strcmp(key, "tcp_port")))
	{
		++v->unknown;
	}
	return 0;
}

TEST(unknown_keys_found_by_walk)
{
	ini_doc_t* doc = parse("[server]\nip = 1.2.3.4\ntcp_port = 1\nbogus = 2\n[extra]\nk = v\n");
	visit_t v = { 0, 0 };

	ASSERT_TRUE(NULL != doc);
	ASSERT_EQ_INT(VPN_OK, INI_ForEach(doc, visit, &v));
	ASSERT_EQ_INT(4, v.count);
	ASSERT_EQ_INT(2, v.unknown);
	INI_Destroy(doc);
}

TEST(save_changed_value_keeps_everything_else)
{
	ini_doc_t* doc = parse(SAMPLE);
	char* out = NULL;
	const char* expected =
		"; vpn-client configuration\n"
		"[server]\n"
		"ip = 203.0.113.10\n"
		"tcp_port = 443\n"
		"udp_port = 52550\n"
		"\n"
		"[tunnel]\n"
		"udp_enabled = false\n"
		"dns_servers = 1.1.1.1,9.9.9.9" /* the anchor eats one blank */
		"                  ; comma separated IPv4 list\n"
		"kill_switch = false\n"
		"rekey_interval_s = 60            ; client-only\n"
		"\n"
		"# hash comment\n"
		"[logging]\n"
		"level = debug                    ; error | warn | info | debug\n"
		"file = /var/log/vpn.log\n";

	ASSERT_TRUE(NULL != doc);
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "tunnel", "udp_enabled", "false"));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "tunnel", "dns_servers", "1.1.1.1,9.9.9.9"));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "tunnel", "rekey_interval_s", "60"));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "logging", "level", "debug"));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "logging", "file", "/var/log/vpn.log"));
	out = render(doc);
	ASSERT_TRUE(0 == strcmp(expected, out));
	ASSERT_TRUE(0 == strcmp("debug", INI_Get(doc, "logging", "level")));
	free(out);
	/* setting back an empty value round-trips through a reparse */
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "tunnel", "dns_servers", ""));
	out = render(doc);
	INI_Destroy(doc);
	doc = parse(out);
	ASSERT_TRUE(NULL != doc);
	ASSERT_TRUE(0 == strcmp("", INI_Get(doc, "tunnel", "dns_servers")));
	ASSERT_TRUE(0 == strcmp("60", INI_Get(doc, "tunnel", "rekey_interval_s")));
	free(out);
	INI_Destroy(doc);
}

TEST(value_glued_to_comment_gets_a_space)
{
	ini_doc_t* doc = parse("[a]\nk =;c\nm = ; note\n");
	ini_doc_t* back = NULL;
	char* out = NULL;

	ASSERT_TRUE(NULL != doc);
	ASSERT_TRUE(0 == strcmp(";c", INI_Get(doc, "a", "k")));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "a", "m", "v"));
	out = render(doc);
	ASSERT_TRUE(0 == strcmp("[a]\nk =;c\nm = v ; note\n", out));
	back = parse(out);
	ASSERT_TRUE(NULL != back);
	ASSERT_TRUE(0 == strcmp("v", INI_Get(back, "a", "m")));
	free(out);
	INI_Destroy(back);
	INI_Destroy(doc);
}

TEST(append_missing_key_and_section)
{
	ini_doc_t* doc = parse("[server]\nip = 1.2.3.4\n\n[tunnel]\nkill_switch = false\n");
	char* out = NULL;
	const char* expected = "[server]\nip = 1.2.3.4\ntcp_port = 443\n\n[tunnel]\n"
	                       "kill_switch = false\n\n[paths]\nstate_file = /tmp/s\n";

	ASSERT_TRUE(NULL != doc);
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "server", "tcp_port", "443"));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "paths", "state_file", "/tmp/s"));
	out = render(doc);
	ASSERT_TRUE(0 == strcmp(expected, out));
	free(out);
	INI_Destroy(doc);

	doc = INI_CreateEmpty();
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "a", "x", "1"));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "a", "y", "2"));
	out = render(doc);
	ASSERT_TRUE(0 == strcmp("[a]\nx = 1\ny = 2\n", out));
	free(out);
	INI_Destroy(doc);
}

TEST(set_rejects_bad_values)
{
	ini_doc_t* doc = parse("[a]\nx = 1\n");

	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a", "x", "two\nlines"));
	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a", "x", " lead"));
	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a", "x", "trail "));
	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a", "x", "v ;c"));
	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a", "x", ";c"));
	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a", "bad key", "v"));
	ASSERT_EQ_INT(VPN_EINVAL, INI_Set(doc, "a]", "k", "v"));
	ASSERT_TRUE(0 == strcmp("1", INI_Get(doc, "a", "x")));
	INI_Destroy(doc);
}

TEST(no_trailing_newline_and_crlf)
{
	ini_doc_t* doc = parse("[a]\r\nx = 1\r\ny = 2");
	char* out = NULL;

	ASSERT_TRUE(NULL != doc);
	ASSERT_TRUE(0 == strcmp("1", INI_Get(doc, "a", "x")));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "a", "y", "3"));
	out = render(doc);
	ASSERT_TRUE(0 == strcmp("[a]\r\nx = 1\r\ny = 3", out));
	free(out);
	INI_Destroy(doc);
}

TEST(atomic_save_and_load)
{
	char dir[256];
	char path[300];
	char tmp[310];
	ini_doc_t* doc = parse(SAMPLE);
	ini_doc_t* back = NULL;
	struct stat st;
	char* text = NULL;
	int line = 0;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/client.conf", dir);
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	ASSERT_EQ_INT(0, TU_WriteFile(path, SAMPLE, 0600));
	ASSERT_EQ_INT(VPN_OK, INI_Set(doc, "server", "tcp_port", "4443"));
	ASSERT_EQ_INT(VPN_OK, INI_Save(doc, path));
	ASSERT_EQ_INT(0, stat(path, &st));
	ASSERT_EQ_INT(0600, st.st_mode & 0777);
	ASSERT_TRUE(0 != access(tmp, F_OK));
	ASSERT_EQ_INT(VPN_OK, INI_Load(path, &back, &line));
	ASSERT_TRUE(0 == strcmp("4443", INI_Get(back, "server", "tcp_port")));
	text = TU_ReadFile(path, NULL);
	ASSERT_TRUE(NULL != strstr(text, "dns_servers =                   ; comma separated IPv4 list\n"));
	free(text);
	ASSERT_EQ_INT(VPN_EIO, INI_Load("/nonexistent/x.conf", &back, &line));
	INI_Destroy(back);
	INI_Destroy(doc);
	TU_RemoveDir(dir);
}
