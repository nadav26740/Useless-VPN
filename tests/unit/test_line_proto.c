#include "test_main.h"
#include "vpn/error.h"
#include "vpn/line_proto.h"

TEST(reader_lines_and_partial)
{
	line_reader_t* r = LINE_CreateReader(2048);
	char* line = NULL;
	size_t len = 0;

	ASSERT_TRUE(NULL != r);
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderAppend(r, "status\nget tun", 14));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderNext(r, &line, &len));
	ASSERT_TRUE(0 == strcmp("status", line));
	ASSERT_EQ_INT(6, len);
	ASSERT_EQ_INT(VPN_EAGAIN, LINE_ReaderNext(r, &line, &len));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderAppend(r, "nel.mtu\r\n\n", 10));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderNext(r, &line, &len));
	ASSERT_TRUE(0 == strcmp("get tunnel.mtu", line));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderNext(r, &line, &len));
	ASSERT_TRUE(0 == strcmp("", line));
	ASSERT_EQ_INT(VPN_EAGAIN, LINE_ReaderNext(r, &line, &len));
	ASSERT_EQ_INT(0, LINE_ReaderBuffered(r));
	LINE_DestroyReader(r);
	ASSERT_TRUE(NULL == LINE_CreateReader(100));
}

TEST(reader_1024_byte_limit)
{
	line_reader_t* r = LINE_CreateReader(4096);
	char big[2000];
	char* line = NULL;
	size_t len = 0;

	memset(big, 'a', sizeof(big));
	/* 1023 bytes + '\n' = 1024: accepted */
	big[1023] = '\n';
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderAppend(r, big, 1024));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderNext(r, &line, &len));
	ASSERT_EQ_INT(1023, len);
	/* 1024 bytes + '\n': too long, even before the newline arrives */
	big[1023] = 'a';
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderAppend(r, big, 1023));
	ASSERT_EQ_INT(VPN_EAGAIN, LINE_ReaderNext(r, &line, &len));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderAppend(r, "a", 1));
	ASSERT_EQ_INT(VPN_EPROTO, LINE_ReaderNext(r, &line, &len));
	LINE_ResetReader(r);
	ASSERT_EQ_INT(0, LINE_ReaderBuffered(r));
	LINE_DestroyReader(r);
}

TEST(reader_space_commit_and_full)
{
	line_reader_t* r = LINE_CreateReader(LINE_MAX_LEN);
	char* ptr = NULL;
	size_t space = 0;
	char* line = NULL;

	ASSERT_EQ_INT(VPN_OK, LINE_ReaderSpace(r, &ptr, &space));
	ASSERT_EQ_INT(LINE_MAX_LEN, space);
	memcpy(ptr, "quit\nsta", 8);
	LINE_ReaderCommit(r, 8);
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderNext(r, &line, NULL));
	ASSERT_TRUE(0 == strcmp("quit", line));
	ASSERT_EQ_INT(VPN_OK, LINE_ReaderSpace(r, &ptr, &space));
	ASSERT_EQ_INT(LINE_MAX_LEN - 3, space);
	ASSERT_TRUE(0 == strncmp("sta", ptr - 3, 3));
	ASSERT_EQ_INT(VPN_EBUSY, LINE_ReaderAppend(r, ptr, space + 1));
	LINE_DestroyReader(r);
}

TEST(split_fields)
{
	char line[] = "set  tunnel.kill_switch true ";
	char empty[] = "   ";
	char many[] = "a b c d";
	char* argv[LINE_MAX_ARGS];
	int argc = 0;

	ASSERT_EQ_INT(VPN_OK, LINE_Split(line, argv, LINE_MAX_ARGS, &argc));
	ASSERT_EQ_INT(3, argc);
	ASSERT_TRUE(0 == strcmp("set", argv[0]));
	ASSERT_TRUE(0 == strcmp("tunnel.kill_switch", argv[1]));
	ASSERT_TRUE(0 == strcmp("true", argv[2]));
	ASSERT_EQ_INT(VPN_OK, LINE_Split(empty, argv, LINE_MAX_ARGS, &argc));
	ASSERT_EQ_INT(0, argc);
	ASSERT_EQ_INT(VPN_EINVAL, LINE_Split(many, argv, 3, &argc));
}

TEST(format_lines)
{
	char out[LINE_MAX_LEN + 8];
	char big[LINE_MAX_LEN];
	size_t len = 0;

	ASSERT_EQ_INT(VPN_OK, LINE_Format(out, sizeof(out), &len, LINE_KIND_OK, NULL));
	ASSERT_TRUE(0 == strcmp("OK\n", out));
	ASSERT_EQ_INT(3, len);
	ASSERT_EQ_INT(VPN_OK, LINE_Format(out, sizeof(out), &len, LINE_KIND_OK, "count=%d", 2));
	ASSERT_TRUE(0 == strcmp("OK count=2\n", out));
	ASSERT_EQ_INT(VPN_OK,
	              LINE_Format(out, sizeof(out), NULL, LINE_KIND_ERR, "invalid %s", "out of\nrange"));
	ASSERT_TRUE(0 == strcmp("ERR invalid out of range\n", out));
	ASSERT_EQ_INT(VPN_OK, LINE_Format(out, sizeof(out), NULL, LINE_KIND_ROW, "name=%s", "alice"));
	ASSERT_TRUE(0 == strcmp("ROW name=alice\n", out));
	ASSERT_EQ_INT(VPN_OK, LINE_Format(out, sizeof(out), NULL, LINE_KIND_EVENT, "state RUNNING"));
	ASSERT_TRUE(0 == strcmp("EVENT state RUNNING\n", out));
	ASSERT_EQ_INT(VPN_EINVAL, LINE_Format(out, 3, NULL, LINE_KIND_OK, NULL));
	ASSERT_EQ_INT(VPN_EINVAL, LINE_Format(out, sizeof(out), NULL, LINE_KIND_OTHER, NULL));
	/* "OK " + 1020 chars + '\n' = 1024 fits; one more doesn't */
	memset(big, 'x', sizeof(big));
	big[1020] = '\0';
	ASSERT_EQ_INT(VPN_OK, LINE_Format(out, sizeof(out), &len, LINE_KIND_OK, "%s", big));
	ASSERT_EQ_INT(LINE_MAX_LEN, len);
	big[1020] = 'x';
	big[1021] = '\0';
	ASSERT_EQ_INT(VPN_EINVAL, LINE_Format(out, sizeof(out), &len, LINE_KIND_OK, "%s", big));
}

TEST(kind_rest_and_count)
{
	size_t n = 0;

	ASSERT_EQ_INT(LINE_KIND_OK, LINE_Kind("OK"));
	ASSERT_EQ_INT(LINE_KIND_OK, LINE_Kind("OK state=RUNNING"));
	ASSERT_EQ_INT(LINE_KIND_ERR, LINE_Kind("ERR bad_command"));
	ASSERT_EQ_INT(LINE_KIND_ROW, LINE_Kind("ROW name=a"));
	ASSERT_EQ_INT(LINE_KIND_EVENT, LINE_Kind("EVENT state RUNNING"));
	ASSERT_EQ_INT(LINE_KIND_OTHER, LINE_Kind("OKAY"));
	ASSERT_EQ_INT(LINE_KIND_OTHER, LINE_Kind(NULL));
	ASSERT_TRUE(0 == strcmp("name=a fp=x", LINE_Rest("ROW name=a fp=x")));
	ASSERT_TRUE(0 == strcmp("", LINE_Rest("OK")));
	ASSERT_EQ_INT(VPN_OK, LINE_ParseCount("OK count=12", &n));
	ASSERT_EQ_INT(12, n);
	ASSERT_EQ_INT(VPN_OK, LINE_ParseCount("OK count=0", &n));
	ASSERT_EQ_INT(0, n);
	ASSERT_EQ_INT(VPN_EPROTO, LINE_ParseCount("OK count=", &n));
	ASSERT_EQ_INT(VPN_EPROTO, LINE_ParseCount("OK count=3x", &n));
	ASSERT_EQ_INT(VPN_EPROTO, LINE_ParseCount("OK users=3", &n));
	ASSERT_EQ_INT(VPN_EPROTO, LINE_ParseCount("OK count=99999999999", &n));
}
