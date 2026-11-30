#include "test_main.h"
#include "test_util.h"
#include "vpn/crypto.h"
#include "vpn/error.h"
#include "vpn/keyfile.h"

#include <sys/wait.h>

#ifndef VPNCTL_PATH
#error "VPNCTL_PATH must point at the built vpnctl"
#endif

/* Runs vpnctl with args, captures the first stdout line, returns the exit code (-1 on failure). */
static int run_vpnctl(const char* args, char* out, size_t cap)
{
	char cmd[1024];
	FILE* p = NULL;
	int status = 0;

	snprintf(cmd, sizeof(cmd), "'%s' %s 2>/dev/null", VPNCTL_PATH, args);
	p = popen(cmd, "r");
	if (NULL == p)
	{
		return -1;
	}
	out[0] = '\0';
	if (NULL != fgets(out, (int)cap, p))
	{
		out[strcspn(out, "\n")] = '\0';
	}
	while (EOF != fgetc(p))
	{
	}
	status = pclose(p);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

TEST(writes_0600_seed_and_prints_matching_key)
{
	char dir[256];
	char path[300];
	char args[400];
	char out[256];
	char expected[KEYFILE_PUBLIC_TEXT_SIZE];
	uint8_t seed[KEYFILE_SEED_SIZE];
	uint8_t pub[KEYFILE_PUB_SIZE];
	struct stat st;

	ASSERT_EQ_INT(VPN_OK, CRYPTO_Init());
	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/client_key", dir);
	snprintf(args, sizeof(args), "keygen '%s'", path);
	ASSERT_EQ_INT(0, run_vpnctl(args, out, sizeof(out)));
	ASSERT_EQ_INT(0, stat(path, &st));
	ASSERT_TRUE(S_ISREG(st.st_mode));
	ASSERT_EQ_INT(0600, st.st_mode & 07777);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_PublicFromSeed(seed, pub));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_FormatPublic(pub, expected, sizeof(expected)));
	ASSERT_TRUE(0 == strncmp("ed25519 ", out, 8));
	ASSERT_TRUE(0 == strcmp(expected, out));
	CRYPTO_Zeroize(seed, sizeof(seed));
	TU_RemoveDir(dir);
}

TEST(two_runs_give_different_keys)
{
	char dir[256];
	char args[400];
	char out1[256];
	char out2[256];

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(args, sizeof(args), "keygen '%s/a'", dir);
	ASSERT_EQ_INT(0, run_vpnctl(args, out1, sizeof(out1)));
	snprintf(args, sizeof(args), "keygen '%s/b'", dir);
	ASSERT_EQ_INT(0, run_vpnctl(args, out2, sizeof(out2)));
	ASSERT_TRUE(0 != strcmp(out1, out2));
	TU_RemoveDir(dir);
}

TEST(refuses_to_overwrite)
{
	char dir[256];
	char path[300];
	char args[400];
	char out[256];
	char* before = NULL;
	char* after = NULL;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/host_key", dir);
	snprintf(args, sizeof(args), "keygen '%s'", path);
	ASSERT_EQ_INT(0, run_vpnctl(args, out, sizeof(out)));
	before = TU_ReadFile(path, NULL);
	ASSERT_EQ_INT(1, run_vpnctl(args, out, sizeof(out)));
	ASSERT_TRUE(0 == strcmp("", out));
	after = TU_ReadFile(path, NULL);
	ASSERT_TRUE(NULL != before && NULL != after);
	ASSERT_TRUE(0 == strcmp(before, after));
	free(before);
	free(after);
	TU_RemoveDir(dir);
}

TEST(unwritable_path_is_an_error)
{
	char out[256];

	ASSERT_EQ_INT(1, run_vpnctl("keygen /nonexistent-dir/key", out, sizeof(out)));
}

TEST(usage_errors_exit_2)
{
	char out[256];

	ASSERT_EQ_INT(2, run_vpnctl("", out, sizeof(out)));
	ASSERT_EQ_INT(2, run_vpnctl("keygen", out, sizeof(out)));
	ASSERT_EQ_INT(2, run_vpnctl("keygen a b", out, sizeof(out)));
	ASSERT_EQ_INT(2, run_vpnctl("-s /tmp/x.sock keygen /tmp/k", out, sizeof(out)));
	ASSERT_EQ_INT(2, run_vpnctl("frobnicate", out, sizeof(out)));
}
