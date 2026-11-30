#include "test_main.h"
#include "test_util.h"
#include "vpn/error.h"
#include "vpn/log.h"

#include <pthread.h>

#define LINES_PER_THREAD 2000

typedef struct
{
	i_logger_t logger;
	const char* name;
} writer_arg_t;

static void* writer_thread(void* p)
{
	writer_arg_t* arg = p;
	int i = 0;

	pthread_setname_np(pthread_self(), arg->name);
	for (i = 0; LINES_PER_THREAD > i; ++i)
	{
		LOG_INFO(arg->logger, "%s line %d with some padding to make the write longer %s", arg->name,
		         i, "................................................................");
	}
	return NULL;
}

static int count_lines_from(const char* text, const char* name, int* bad)
{
	char needle[64];
	const char* line = text;
	int count = 0;

	snprintf(needle, sizeof(needle), " INFO  [%s] %s line ", name, name);
	while ('\0' != *line)
	{
		const char* end = strchr(line, '\n');
		size_t len = (NULL == end) ? strlen(line) : (size_t)(end - line);

		if (NULL == end)
		{
			++*bad;
			break;
		}
		/* "YYYY-MM-DDTHH:MM:SS.mmmZ" then the tag, the thread and the message */
		if (24 > len || 'Z' != line[23] || 'T' != line[10])
		{
			++*bad;
		}
		else if (0 == strncmp(line + 24, needle, strlen(needle)))
		{
			const char* tail = end - 4;

			if (0 != strncmp(tail, "....", 4))
			{
				++*bad;
			}
			++count;
		}
		line = end + 1;
	}
	return count;
}

TEST(concurrent_lines_stay_whole)
{
	char dir[256];
	char path[300];
	fd_logger_t* logger = NULL;
	pthread_t t1;
	pthread_t t2;
	writer_arg_t a1;
	writer_arg_t a2;
	char* text = NULL;
	int bad = 0;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/log.txt", dir);
	logger = LOG_CreateFile(path, LOG_LEVEL_DEBUG);
	ASSERT_TRUE(NULL != logger);
	a1.logger = LOG_AsLogger(logger);
	a1.name = "alpha";
	a2.logger = LOG_AsLogger(logger);
	a2.name = "beta";
	pthread_create(&t1, NULL, writer_thread, &a1);
	pthread_create(&t2, NULL, writer_thread, &a2);
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	LOG_Destroy(logger);

	text = TU_ReadFile(path, NULL);
	ASSERT_TRUE(NULL != text);
	ASSERT_EQ_INT(LINES_PER_THREAD, count_lines_from(text, "alpha", &bad));
	ASSERT_EQ_INT(LINES_PER_THREAD, count_lines_from(text, "beta", &bad));
	ASSERT_EQ_INT(0, bad);
	free(text);
	TU_RemoveDir(dir);
}

TEST(level_filter_and_newlines)
{
	char dir[256];
	char path[300];
	fd_logger_t* logger = NULL;
	i_logger_t lg;
	char* text = NULL;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/log.txt", dir);
	logger = LOG_CreateFile(path, LOG_LEVEL_WARN);
	ASSERT_TRUE(NULL != logger);
	lg = LOG_AsLogger(logger);
	LOG_DEBUG(lg, "hidden debug");
	LOG_INFO(lg, "hidden info");
	LOG_WARN(lg, "shown\nwarn");
	LOG_SetLevel(lg, LOG_LEVEL_DEBUG);
	LOG_DEBUG(lg, "shown debug");
	LOG_Destroy(logger);

	text = TU_ReadFile(path, NULL);
	ASSERT_TRUE(NULL != text);
	ASSERT_TRUE(NULL == strstr(text, "hidden"));
	ASSERT_TRUE(NULL != strstr(text, "WARN  ["));
	ASSERT_TRUE(NULL != strstr(text, "shown warn\n"));
	ASSERT_TRUE(NULL != strstr(text, "shown debug\n"));
	free(text);
	TU_RemoveDir(dir);
}

TEST(long_message_is_truncated_to_one_line)
{
	char dir[256];
	char path[300];
	char big[4000];
	fd_logger_t* logger = NULL;
	size_t len = 0;
	char* text = NULL;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/log.txt", dir);
	memset(big, 'x', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';
	logger = LOG_CreateFile(path, LOG_LEVEL_INFO);
	ASSERT_TRUE(NULL != logger);
	LOG_INFO(LOG_AsLogger(logger), "%s", big);
	LOG_Destroy(logger);
	text = TU_ReadFile(path, &len);
	ASSERT_TRUE(NULL != text);
	ASSERT_TRUE(LOG_LINE_MAX >= len);
	ASSERT_TRUE('\n' == text[len - 1]);
	ASSERT_TRUE(strchr(text, '\n') == text + len - 1);
	free(text);
	TU_RemoveDir(dir);
}

TEST(parse_level)
{
	log_level_t lvl = LOG_LEVEL_ERROR;

	ASSERT_EQ_INT(VPN_OK, LOG_ParseLevel("debug", &lvl));
	ASSERT_EQ_INT(LOG_LEVEL_DEBUG, lvl);
	ASSERT_EQ_INT(VPN_OK, LOG_ParseLevel("warn", &lvl));
	ASSERT_EQ_INT(LOG_LEVEL_WARN, lvl);
	ASSERT_EQ_INT(VPN_EINVAL, LOG_ParseLevel("verbose", &lvl));
	ASSERT_TRUE(0 == strcmp("info", LOG_LevelName(LOG_LEVEL_INFO)));
}
