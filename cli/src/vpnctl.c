/*
 * vpnctl: control tool for vpn-client (SRD/docs/04-config-and-control.md §5).
 *
 * Phase 2 implements the offline `keygen` command. The socket commands (status, get, set,
 * disconnect, fingerprint, watch) arrive with the client in phase 9, and `import` in phase 10.
 *
 * Exit codes: 0 success (reply OK), 1 error (reply ERR), 2 usage error or socket unreachable.
 */
#include "vpn/crypto.h"
#include "vpn/error.h"
#include "vpn/keyfile.h"

#include <stdio.h>
#include <string.h>

#define VPNCTL_EXIT_OK 0
#define VPNCTL_EXIT_ERR 1
#define VPNCTL_EXIT_USAGE 2

/**
 * @brief Prints the usage text to stderr.
 */
static void VPNCTL_Usage(void);

/**
 * @brief `vpnctl keygen <out_path>`: writes a new Ed25519 seed file (0600) and prints the public
 *        key as `ed25519 <base64>`. Refuses to overwrite an existing file.
 * @param out_path Path of the seed file to create.
 * @return VPNCTL_EXIT_OK, or VPNCTL_EXIT_ERR when the file exists or can't be written.
 */
static int VPNCTL_Keygen(const char* out_path);

static void VPNCTL_Usage(void)
{
	fputs("usage:\n"
	      "  vpnctl [-s <socket_path>] status | get <key> | set <key> <value> | disconnect\n"
	      "  vpnctl [-s <socket_path>] fingerprint accept|reject\n"
	      "  vpnctl [-s <socket_path>] watch\n"
	      "  vpnctl keygen <out_path>\n"
	      "  vpnctl import <bundle> [--dir /etc/vpnclient] [--force]\n",
	      stderr);
}

static int VPNCTL_Keygen(const char* out_path)
{
	uint8_t seed[KEYFILE_SEED_SIZE];
	uint8_t pub[KEYFILE_PUB_SIZE];
	char text[KEYFILE_PUBLIC_TEXT_SIZE];
	i_crypto_t crypto;
	int rc = VPN_OK;

	if (VPN_OK != CRYPTO_Init())
	{
		fputs("vpnctl: libsodium initialisation failed\n", stderr);
		return VPNCTL_EXIT_ERR;
	}
	crypto = CRYPTO_CreateSodium();
	crypto.vtbl->random(crypto.self, seed, sizeof(seed));
	rc = KEYFILE_PublicFromSeed(seed, pub);
	if (VPN_OK == rc)
	{
		rc = KEYFILE_SaveSeed(out_path, seed, false);
	}
	CRYPTO_Zeroize(seed, sizeof(seed));
	if (VPN_EBUSY == rc)
	{
		fprintf(stderr, "vpnctl: %s already exists, not overwriting it\n", out_path);
		return VPNCTL_EXIT_ERR;
	}
	if (VPN_OK != rc)
	{
		fprintf(stderr, "vpnctl: can't write %s: %s\n", out_path, VPN_StrError(rc));
		return VPNCTL_EXIT_ERR;
	}
	(void)KEYFILE_FormatPublic(pub, text, sizeof(text));
	printf("%s\n", text);
	return (0 == fflush(stdout)) ? VPNCTL_EXIT_OK : VPNCTL_EXIT_ERR;
}

int main(int argc, char** argv)
{
	int first = 1;

	if (3 <= argc && 0 == strcmp("-s", argv[1]))
	{
		first = 3;
	}
	if (first >= argc)
	{
		VPNCTL_Usage();
		return VPNCTL_EXIT_USAGE;
	}
	if (0 == strcmp("keygen", argv[first]))
	{
		if (1 != first || 3 != argc)
		{
			VPNCTL_Usage();
			return VPNCTL_EXIT_USAGE;
		}
		return VPNCTL_Keygen(argv[2]);
	}
	if (0 == strcmp("status", argv[first]) || 0 == strcmp("get", argv[first]) ||
	    0 == strcmp("set", argv[first]) || 0 == strcmp("disconnect", argv[first]) ||
	    0 == strcmp("fingerprint", argv[first]) || 0 == strcmp("watch", argv[first]) ||
	    0 == strcmp("import", argv[first]))
	{
		fprintf(stderr, "vpnctl: '%s' is not implemented yet\n", argv[first]);
		return VPNCTL_EXIT_USAGE;
	}
	VPNCTL_Usage();
	return VPNCTL_EXIT_USAGE;
}
