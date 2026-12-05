#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/bundle.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/server/user_manager.hpp"

#include <filesystem>
#include <sys/stat.h>

using namespace vpn;
using server::UserManager;

namespace
{

/** A server with its user files in a temporary folder. */
struct Setup
{
	test::TempDir dir;
	server::ServerSettings settings;
	crypto::PublicKey host_key{ 7 };

	Setup()
	{
		settings.public_address = { 203, 0, 113, 10 };
		settings.tcp_port = 4443;
		settings.authorized_clients = dir.file("authorized_clients");
		settings.users_dir = dir.file("bundles");
		test::write_text(settings.authorized_clients, "# users\n");
	}

	[[nodiscard]] UserManager manager() const
	{
		UserManager users(settings, host_key);
		FileError error;

		EXPECT_EQ(Err::ok, users.load(error));
		return users;
	}
};

std::optional<TunConfig::Ip4> offline(const crypto::PublicKey& /*key*/)
{
	return std::nullopt;
}

} // namespace

TEST(create_user_writes_a_bundle_and_a_line)
{
	const Setup setup;
	UserManager users = setup.manager();
	server::CreatedUser created;
	std::string reason;
	bundle::Bundle bundle;
	struct stat info = {};

	ASSERT_EQ(Err::ok, users.create_user("alice", {}, created, reason));
	ASSERT_EQ(setup.dir.file("bundles/alice.bundle"), created.bundle_path);
	ASSERT_EQ(0, ::stat(created.bundle_path.c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U);

	ASSERT_EQ(Err::ok, bundle::load(created.bundle_path, bundle));
	ASSERT_EQ(std::string("alice"), bundle.name);
	ASSERT_EQ(std::string("203.0.113.10"), bundle.server.ip);
	ASSERT_BYTES_EQ(setup.host_key, bundle.server.key);
	ASSERT_TRUE(std::string::npos != bundle.client_conf.find("tcp_port = 4443"));

	crypto::PublicKey key{};
	ASSERT_EQ(Err::ok, crypto::ed25519_public(bundle.seed, key));
	ASSERT_EQ(keyfile::fingerprint(key), created.fingerprint);

	// A new manager reads the line back.
	const UserManager again = setup.manager();
	ASSERT_EQ(1U, again.size());
	ASSERT_BYTES_EQ(key, again.clients()[0].key);
	ASSERT_EQ(std::string("# users\n") + keyfile::public_text(key) + " name=alice\n",
	          test::read_text(setup.settings.authorized_clients));
}

TEST(create_user_refuses_bad_and_taken_names)
{
	const Setup setup;
	UserManager users = setup.manager();
	server::CreatedUser created;
	std::string reason;

	ASSERT_EQ(Err::invalid, users.create_user("Alice", {}, created, reason));
	ASSERT_EQ(Err::ok, users.create_user("alice", {}, created, reason));
	ASSERT_EQ(Err::busy, users.create_user("alice", {}, created, reason));
	ASSERT_EQ(1U, users.size());
}

TEST(a_failed_save_leaves_no_bundle)
{
	Setup setup;

	setup.settings.authorized_clients = setup.dir.file("missing/authorized_clients");
	UserManager users(setup.settings, setup.host_key);
	server::CreatedUser created;
	std::string reason;

	ASSERT_EQ(Err::io, users.create_user("alice", {}, created, reason));
	ASSERT_TRUE(!reason.empty());
	ASSERT_TRUE(!std::filesystem::exists(setup.dir.file("bundles/alice.bundle")));
	ASSERT_EQ(0U, users.size());
}

TEST(delete_user_removes_the_line_and_the_bundle)
{
	const Setup setup;
	UserManager users = setup.manager();
	server::CreatedUser created;
	std::string reason;

	ASSERT_EQ(Err::ok, users.create_user("alice", {}, created, reason));
	ASSERT_EQ(Err::ok, users.delete_user("alice", reason));
	ASSERT_TRUE(!std::filesystem::exists(created.bundle_path));
	ASSERT_EQ(std::string("# users\n"), test::read_text(setup.settings.authorized_clients));
	ASSERT_EQ(Err::invalid, users.delete_user("alice", reason));
}

TEST(list_rows_show_who_is_online)
{
	const Setup setup;
	UserManager users = setup.manager();
	server::CreatedUser created;
	std::string reason;

	ASSERT_EQ(Err::ok, users.create_user("alice", {}, created, reason));
	const std::vector<std::string> away = users.list_rows(offline);
	const std::vector<std::string> here = users.list_rows(
	    [](const crypto::PublicKey&) { return std::optional(TunConfig::Ip4{ 10, 8, 0, 2 }); });

	ASSERT_EQ(1U, away.size());
	ASSERT_EQ(std::string("name=alice fp=") + created.fingerprint +
	              " pinned=none online=no tun_ip=none",
	          away[0]);
	ASSERT_EQ(std::string("name=alice fp=") + created.fingerprint +
	              " pinned=none online=yes tun_ip=10.8.0.2",
	          here[0]);
}

TEST(a_bad_reload_keeps_the_old_list)
{
	const Setup setup;
	UserManager users = setup.manager();
	server::CreatedUser created;
	std::string reason;
	FileError error;

	ASSERT_EQ(Err::ok, users.create_user("alice", {}, created, reason));
	test::write_text(setup.settings.authorized_clients, "garbage\n");
	ASSERT_EQ(Err::protocol, users.load(error));
	ASSERT_EQ(1U, error.line);
	ASSERT_EQ(1U, users.size());
}
