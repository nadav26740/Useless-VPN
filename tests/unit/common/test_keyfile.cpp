#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/keyfile.hpp"

#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

using namespace vpn;

// RFC 8032 §7.1, test 1. The texts come from the openssl and base64 programs.
static const std::string SEED_HEX =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
static const std::string SEED_TEXT = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";
static const std::string KEY_TEXT = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
static const std::string FINGERPRINT = "SHA256:If4x36FUomFia/hUBG/SJxt77UtqvkWqWId+9H+XIbk";

static crypto::SecretKey make_seed()
{
	crypto::SecretKey seed;

	std::ranges::copy(test::from_hex(SEED_HEX), seed.span().begin());
	return seed;
}

static crypto::PublicKey make_key()
{
	crypto::PublicKey key{};

	ASSERT_EQ(Err::ok, crypto::ed25519_public(make_seed(), key));
	return key;
}

static unsigned mode_of(const std::string& path)
{
	struct stat info = {};

	ASSERT_EQ(0, ::lstat(path.c_str(), &info));
	return info.st_mode & 07777U;
}

TEST(key_text_matches_known_values)
{
	ASSERT_EQ("ed25519 " + KEY_TEXT, keyfile::public_text(make_key()));
	ASSERT_EQ(FINGERPRINT, keyfile::fingerprint(make_key()));
}

TEST(decode_key_is_strict)
{
	crypto::PublicKey key{};
	const crypto::PublicKey zero{};

	for (const std::string& bad : std::vector<std::string>{
	         "", "Zm9v", KEY_TEXT + "=", KEY_TEXT + "\n", KEY_TEXT.substr(0, 43),
	         " " + KEY_TEXT.substr(0, 43),              // leading space
	         KEY_TEXT.substr(0, 43) + " ",              // space instead of padding
	         KEY_TEXT.substr(0, 42) + "==",             // 31 bytes
	         KEY_TEXT.substr(0, 43) + "A",              // 33 bytes
	         KEY_TEXT.substr(0, 42) + "p=",             // stray bits: "o" and "p" give the same bytes
	         "1=" + KEY_TEXT.substr(2),                 // padding in the middle
	         "-" + KEY_TEXT.substr(1),                  // URL-safe alphabet
	         KEY_TEXT.substr(0, 20) + "\n" + KEY_TEXT.substr(21),
	         KEY_TEXT.substr(0, 20) + std::string(1, '\0') + KEY_TEXT.substr(21) })
	{
		ASSERT_EQ(Err::protocol, keyfile::decode_key(bad, key));
	}
	ASSERT_BYTES_EQ(zero, key);
	ASSERT_EQ(Err::ok, keyfile::decode_key(KEY_TEXT, key));
	ASSERT_BYTES_EQ(make_key(), key);
}

TEST(seed_save_and_load)
{
	const test::TempDir dir;
	const std::string path = dir.file("client_key");
	crypto::SecretKey seed;
	crypto::SecretKey other;

	ASSERT_EQ(Err::ok, keyfile::save_seed(path, make_seed(), false));
	ASSERT_EQ(0600, mode_of(path));
	ASSERT_EQ(SEED_TEXT + "\n", test::read_text(path));
	ASSERT_EQ(Err::ok, keyfile::load_seed(path, ::getuid(), seed));
	ASSERT_BYTES_EQ(make_seed().span(), seed.span());

	other.data()[0] = 1;
	ASSERT_EQ(Err::busy, keyfile::save_seed(path, other, false));
	ASSERT_EQ(SEED_TEXT + "\n", test::read_text(path));
	std::filesystem::permissions(path, std::filesystem::perms(0644));
	ASSERT_EQ(Err::ok, keyfile::save_seed(path, other, true));
	ASSERT_EQ(0600, mode_of(path));
	ASSERT_EQ(Err::ok, keyfile::load_seed(path, ::getuid(), seed));
	ASSERT_BYTES_EQ(other.span(), seed.span());
	ASSERT_EQ(Err::io, keyfile::save_seed(dir.file("no/key"), other, true));
}

TEST(seed_is_never_saved_through_a_symlink)
{
	const test::TempDir dir;

	std::filesystem::create_symlink("target", dir.file("link"));
	ASSERT_EQ(Err::busy, keyfile::save_seed(dir.file("link"), make_seed(), false));
	ASSERT_EQ(Err::invalid, keyfile::save_seed(dir.file("link"), make_seed(), true));
	ASSERT_TRUE(!std::filesystem::exists(dir.file("target")));
}

TEST(seed_mode_and_owner_checks)
{
	const test::TempDir dir;
	const std::string path = dir.file("key");
	crypto::SecretKey seed;

	for (const unsigned mode : { 0640U, 0644U, 0400U, 0700U })
	{
		test::write_text(path, SEED_TEXT + "\n", mode);
		ASSERT_EQ(Err::invalid, keyfile::load_seed(path, ::getuid(), seed));
		std::filesystem::remove(path);
	}
	test::write_text(path, SEED_TEXT + "\n", 0600);
	ASSERT_EQ(Err::ok, keyfile::load_seed(path, ::getuid(), seed));
	ASSERT_EQ(Err::invalid, keyfile::load_seed(path, ::getuid() + 1, seed));
	std::filesystem::create_symlink(path, dir.file("link"));
	ASSERT_EQ(Err::io, keyfile::load_seed(dir.file("link"), ::getuid(), seed));
	ASSERT_EQ(Err::io, keyfile::load_seed(dir.file("missing"), ::getuid(), seed));
	ASSERT_EQ(Err::invalid, keyfile::load_seed(dir.file(""), ::getuid(), seed));
}

TEST(seed_file_content)
{
	const test::TempDir dir;
	const std::string path = dir.file("key");
	crypto::SecretKey seed;

	for (const std::string& good :
	     { "# host key\n\n  " + SEED_TEXT + " \r\n", SEED_TEXT,
	       "# " + std::string(1000, 'x') + "\n" + SEED_TEXT + "\n" })
	{
		test::write_text(path, good, 0600);
		ASSERT_EQ(Err::ok, keyfile::load_seed(path, ::getuid(), seed));
		ASSERT_BYTES_EQ(make_seed().span(), seed.span());
	}
	for (const std::string& bad :
	     { std::string(), std::string("# only a comment\n"), std::string("Zm9v\n"),
	       SEED_TEXT + "\n" + SEED_TEXT + "\n", SEED_TEXT + " x\n",
	       SEED_TEXT + "\n" + std::string(4096, '\n') })
	{
		test::write_text(path, bad, 0600);
		ASSERT_EQ(Err::protocol, keyfile::load_seed(path, ::getuid(), seed));
	}
}

TEST(known_host_lines)
{
	const std::string line = "203.0.113.10 ed25519 " + KEY_TEXT;
	keyfile::KnownHost host;

	ASSERT_EQ(line, keyfile::known_host_text({ "203.0.113.10", make_key() }));
	for (const std::string& good : { line, "  " + line + "\t\r" })
	{
		ASSERT_EQ(Err::ok, keyfile::parse_known_host(good, host));
		ASSERT_EQ(std::string("203.0.113.10"), host.ip);
		ASSERT_BYTES_EQ(make_key(), host.key);
	}
	for (const std::string& skipped : { std::string(), std::string(" \t"), std::string("# comment"),
	                                    "#" + std::string(1000, 'x') })
	{
		ASSERT_EQ(Err::again, keyfile::parse_known_host(skipped, host));
	}
	for (const std::string& bad :
	     { line + " extra", "999.0.0.1 ed25519 " + KEY_TEXT, "010.0.0.1 ed25519 " + KEY_TEXT,
	       "1.2.3.4 rsa " + KEY_TEXT, std::string("1.2.3.4 ed25519 Zm9v"),
	       std::string("1.2.3.4 ed25519"), std::string("1.2.3.4") })
	{
		ASSERT_EQ(Err::protocol, keyfile::parse_known_host(bad, host));
	}
}

TEST(known_hosts_find_and_put)
{
	const test::TempDir dir;
	const std::string path = dir.file("known_hosts");
	const crypto::PublicKey a = make_key();
	const crypto::PublicKey b{ 1, 2, 3 };
	const std::string line_a = keyfile::known_host_text({ "10.0.0.2", a });
	const std::string line_b = keyfile::known_host_text({ "10.0.0.2", b });
	std::optional<crypto::PublicKey> key;

	ASSERT_EQ(Err::ok, keyfile::find_known_host(path, "10.0.0.2", key));
	ASSERT_TRUE(!key.has_value());
	ASSERT_EQ(Err::ok, keyfile::put_known_host(path, { "10.0.0.2", a }));
	ASSERT_EQ(0644, mode_of(path));
	ASSERT_EQ(line_a + "\n", test::read_text(path));
	ASSERT_EQ(Err::ok, keyfile::find_known_host(path, "10.0.0.2", key));
	ASSERT_TRUE(a == key);

	// A replaced line keeps its place, a duplicate goes away, and a missing last newline is added.
	const std::string comment = "# " + std::string(1000, 'x') + "\n\n";
	test::write_text(path, comment + line_a + "\n# end\n" + line_a, 0640);
	ASSERT_EQ(Err::ok, keyfile::put_known_host(path, { "10.0.0.2", b }));
	ASSERT_EQ(comment + line_b + "\n# end\n", test::read_text(path));
	ASSERT_EQ(0640, mode_of(path));
	test::write_text(path, comment + line_a);
	ASSERT_EQ(Err::ok, keyfile::put_known_host(path, { "10.0.0.3", b }));
	ASSERT_EQ(comment + line_a + "\n" + keyfile::known_host_text({ "10.0.0.3", b }) + "\n",
	          test::read_text(path));
	ASSERT_EQ(Err::ok, keyfile::find_known_host(path, "10.0.0.3", key));
	ASSERT_TRUE(b == key);
	ASSERT_EQ(Err::ok, keyfile::find_known_host(path, "10.0.0.9", key));
	ASSERT_TRUE(!key.has_value());
}

TEST(known_hosts_failures_change_nothing)
{
	const test::TempDir dir;
	const std::string path = dir.file("known_hosts");
	const std::string text = keyfile::known_host_text({ "10.0.0.2", make_key() }) + "\ngarbage\n";
	std::optional<crypto::PublicKey> key;

	test::write_text(path, text);
	ASSERT_EQ(Err::protocol, keyfile::find_known_host(path, "10.0.0.2", key));
	ASSERT_TRUE(!key.has_value());
	ASSERT_EQ(Err::protocol, keyfile::put_known_host(path, { "10.0.0.2", make_key() }));
	ASSERT_EQ(Err::invalid, keyfile::put_known_host(path, { "host", make_key() }));
	ASSERT_EQ(text, test::read_text(path));
	ASSERT_EQ(Err::io, keyfile::find_known_host(dir.file(""), "10.0.0.2", key));
}
