#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/atomic_file.hpp"
#include "vpn/client/known_hosts.hpp"
#include "vpn/keyfile.hpp"

#include <algorithm>
#include <string>
#include <sys/stat.h>

using namespace vpn;
using client::HostKeyCheck;
using client::KnownHostsStore;

namespace
{

constexpr TunConfig::Ip4 SERVER{ 203, 0, 113, 10 };
constexpr TunConfig::Ip4 OTHER{ 203, 0, 113, 11 };

crypto::PublicKey key_of(std::uint8_t value)
{
	crypto::PublicKey key{};

	std::ranges::fill(key, value);
	return key;
}

} // namespace

TEST(keys_are_compared)
{
	ASSERT_TRUE(HostKeyCheck::unknown == client::check_host_key(std::nullopt, key_of(1)));
	ASSERT_TRUE(HostKeyCheck::matches == client::check_host_key(key_of(1), key_of(1)));
	ASSERT_TRUE(HostKeyCheck::changed == client::check_host_key(key_of(1), key_of(2)));
}

TEST(the_changed_key_message_names_both_fingerprints)
{
	const std::string text = client::host_key_changed_text(SERVER, key_of(1), key_of(2));

	ASSERT_TRUE(text.starts_with("HOST KEY CHANGED for 203.0.113.10"));
	ASSERT_TRUE(std::string::npos != text.find(keyfile::fingerprint(key_of(1))));
	ASSERT_TRUE(std::string::npos != text.find(keyfile::fingerprint(key_of(2))));
}

TEST(a_missing_file_knows_no_server)
{
	const test::TempDir dir;
	const KnownHostsStore store(dir.file("known_hosts"));
	std::optional<crypto::PublicKey> key = key_of(9);

	ASSERT_EQ(Err::ok, store.lookup(SERVER, key));
	ASSERT_TRUE(!key);
}

TEST(accepted_keys_are_saved_and_never_replaced)
{
	const test::TempDir dir;
	const std::string path = dir.file("known_hosts");
	KnownHostsStore store(path);
	std::optional<crypto::PublicKey> key;
	std::string text;
	struct stat info = {};

	test::write_text(path, "# servers\n", 0600);
	ASSERT_EQ(Err::ok, store.accept(SERVER, key_of(1)));
	ASSERT_EQ(Err::ok, store.accept(OTHER, key_of(2)));
	ASSERT_EQ(Err::ok, store.accept(SERVER, key_of(1))); // already there
	ASSERT_EQ(Err::busy, store.accept(SERVER, key_of(3)));

	ASSERT_EQ(Err::ok, store.lookup(SERVER, key));
	ASSERT_TRUE(key && key_of(1) == *key);
	ASSERT_EQ(Err::ok, store.lookup(OTHER, key));
	ASSERT_TRUE(key && key_of(2) == *key);

	ASSERT_EQ(Err::ok, file::read(path, 4096, text));
	ASSERT_TRUE(text.starts_with("# servers\n"));
	ASSERT_EQ(2, std::ranges::count(text, '\n') - 1);
	ASSERT_EQ(0, ::stat(path.c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U); // the file keeps its mode
}

TEST(a_malformed_file_is_reported)
{
	const test::TempDir dir;
	const std::string path = dir.file("known_hosts");
	KnownHostsStore store(path);
	std::optional<crypto::PublicKey> key;

	test::write_text(path, "203.0.113.10 rsa AAAA\n", 0644);
	ASSERT_EQ(Err::protocol, store.lookup(SERVER, key));
	ASSERT_EQ(Err::protocol, store.accept(OTHER, key_of(1)));
}
