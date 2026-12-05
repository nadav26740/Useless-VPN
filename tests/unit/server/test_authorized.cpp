#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/server/authorized.hpp"

#include <sys/stat.h>

using namespace vpn;
using server::AuthorizedClient;
using server::AuthorizedClients;

namespace
{

constexpr TunConfig::Ip4 SUBNET{ 10, 8, 0, 0 };

crypto::PublicKey key(std::uint8_t id)
{
	crypto::PublicKey out{};

	out[0] = id;
	return out;
}

std::string line(std::uint8_t id, const std::string& fields)
{
	return keyfile::public_text(key(id)) + " " + fields + "\n";
}

/** Parses a file that must be wrong in the given line. */
void expect_error(std::size_t number, const std::string& text)
{
	AuthorizedClients list(SUBNET);
	FileError error;

	ASSERT_EQ(Err::protocol, list.parse(text, error));
	ASSERT_EQ(number, error.line);
	ASSERT_TRUE(!error.reason.empty());
	ASSERT_TRUE(list.clients().empty());
}

} // namespace

TEST(users_are_parsed)
{
	AuthorizedClients list(SUBNET);
	FileError error;

	ASSERT_EQ(Err::ok,
	          list.parse("# users\n\n" + line(1, "name=alice") + line(2, "name=bob ip=10.8.0.20"),
	                     error));
	ASSERT_EQ(2U, list.clients().size());
	ASSERT_TRUE((AuthorizedClient{ "alice", key(1), std::nullopt } == list.find("alice")));
	ASSERT_TRUE((AuthorizedClient{ "bob", key(2), TunConfig::Ip4{ 10, 8, 0, 20 } } ==
	             list.find("bob")));
	ASSERT_TRUE(!list.find("carol"));
}

TEST(bad_lines_are_reported)
{
	expect_error(1, "rsa AAAA name=alice\n");
	expect_error(1, "ed25519 AAAA name=alice\n");
	expect_error(1, line(1, ""));
	expect_error(1, line(1, "name=Alice"));
	expect_error(1, line(1, "name=alice name=bob"));
	expect_error(1, line(1, "name=alice color=red"));
	expect_error(2, "# comment\n" + line(1, "name=alice ip=10.8.0"));
}

TEST(names_keys_and_pins_are_unique)
{
	expect_error(2, line(1, "name=alice") + line(2, "name=alice"));
	expect_error(2, line(1, "name=alice") + line(1, "name=bob"));
	expect_error(3, line(1, "name=alice ip=10.8.0.9") + "\n" + line(2, "name=bob ip=10.8.0.9"));
}

TEST(pins_must_be_client_addresses)
{
	expect_error(1, line(1, "name=alice ip=10.9.0.5"));
	expect_error(1, line(1, "name=alice ip=10.8.0.0"));
	expect_error(1, line(1, "name=alice ip=10.8.0.1")); // the server
	expect_error(1, line(1, "name=alice ip=10.8.0.255"));
}

TEST(saving_keeps_comments_and_blank_lines)
{
	const test::TempDir dir;
	const std::string path = dir.file("authorized_clients");
	const std::string start = "# users\n\n" + line(1, "name=alice   ") + "  # more\n";
	AuthorizedClients list(SUBNET);
	FileError error;
	struct stat info = {};

	test::write_text(path, start);
	ASSERT_EQ(Err::ok, list.load(path, error));
	ASSERT_EQ(start, list.text());
	ASSERT_EQ(Err::ok, list.add({ "bob", key(2), TunConfig::Ip4{ 10, 8, 0, 20 } }));
	ASSERT_EQ(Err::ok, list.save(path));
	ASSERT_EQ(start + line(2, "name=bob ip=10.8.0.20"), test::read_text(path));
	ASSERT_EQ(0, ::stat(path.c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U);

	ASSERT_TRUE(list.remove("bob"));
	ASSERT_TRUE(!list.remove("bob"));
	ASSERT_EQ(start, list.text());
}

TEST(add_refuses_bad_and_taken_users)
{
	AuthorizedClients list(SUBNET);
	FileError error;

	ASSERT_EQ(Err::ok, list.add({ "alice", key(1), std::nullopt }));
	ASSERT_EQ(Err::busy, list.add({ "alice", key(2), std::nullopt }));
	ASSERT_EQ(Err::busy, list.add({ "bob", key(1), std::nullopt }));
	ASSERT_EQ(Err::invalid, list.add({ "b o b", key(2), std::nullopt }));
	ASSERT_EQ(Err::invalid, list.add({ "bob", key(2), TunConfig::Ip4{ 10, 8, 0, 1 } }));
	ASSERT_EQ(1U, list.clients().size());
	ASSERT_EQ(Err::io, list.load("/nonexistent/file", error));
	ASSERT_EQ(0U, error.line);
}
