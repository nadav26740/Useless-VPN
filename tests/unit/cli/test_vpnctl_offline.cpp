// Runs the real vpnctl program: keygen, import and usage errors.
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/bundle.hpp"
#include "vpn/ini.hpp"
#include "vpn/keyfile.hpp"

#include <filesystem>
#include <map>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace vpn;

/** Runs vpnctl, stores its stdout and stderr and returns its exit code. */
static int vpnctl(const test::TempDir& dir, const std::string& args, std::string& out,
                  std::string& err)
{
	const std::string out_path = dir.file("stdout");
	const std::string err_path = dir.file("stderr");
	const std::string command =
	    std::string("'" VPNCTL_PATH "' ") + args + " >'" + out_path + "' 2>'" + err_path + "'";
	const int status = std::system(command.c_str());

	out = test::read_text(out_path);
	err = test::read_text(err_path);
	std::filesystem::remove(out_path);
	std::filesystem::remove(err_path);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/** Runs vpnctl, stores its stdout and returns its exit code. */
static int vpnctl(const test::TempDir& dir, const std::string& args, std::string& out)
{
	std::string err;

	return vpnctl(dir, args, out, err);
}

static unsigned mode_of(const std::string& path)
{
	struct stat info = {};

	ASSERT_EQ(0, ::stat(path.c_str(), &info));
	return info.st_mode & 07777U;
}

/** Every file in a folder with its contents. */
static std::map<std::string, std::string> snapshot(const std::string& path)
{
	std::map<std::string, std::string> files;

	for (const auto& entry : std::filesystem::directory_iterator(path))
	{
		files[entry.path().filename()] = test::read_text(entry.path());
	}
	return files;
}

static bundle::Bundle make_bundle()
{
	bundle::Bundle made;

	made.name = "alice";
	made.created = "2026-11-30T16:52:00Z";
	made.seed.span()[0] = 7;
	made.server = { "203.0.113.10", { 9 } };
	made.client_conf = bundle::make_client_conf("203.0.113.10", 443, 52550);
	return made;
}

/** @brief The bundle's client.conf as import installs it into a folder. */
static std::string installed_conf(const std::string& dir)
{
	ini::Document conf;

	EXPECT_EQ(Err::ok, conf.parse(make_bundle().client_conf));
	EXPECT_EQ(Err::ok, conf.set("paths", "client_key", dir + "/client_key"));
	EXPECT_EQ(Err::ok, conf.set("paths", "known_hosts", dir + "/known_hosts"));
	return conf.text();
}

/** A saved bundle, and the arguments that import it into the folder "etc". */
struct ImportSetup
{
	ImportSetup()
	{
		ASSERT_EQ(Err::ok, bundle::save(dir.file("alice.bundle"), make_bundle()));
	}

	test::TempDir dir;
	std::string etc = dir.file("etc");
	std::string args = "import '" + dir.file("alice.bundle") + "' --dir '" + etc + "'";
	std::string out;
};

TEST(keygen_writes_a_key_and_prints_its_public_half)
{
	const test::TempDir dir;
	const std::string path = dir.file("client_key");
	crypto::SecretKey seed;
	crypto::PublicKey key{};
	std::string out;
	std::string again;

	ASSERT_EQ(0, vpnctl(dir, "keygen '" + path + "'", out));
	ASSERT_EQ(0600, mode_of(path));
	ASSERT_EQ(Err::ok, keyfile::load_seed(path, ::getuid(), seed));
	ASSERT_EQ(Err::ok, crypto::ed25519_public(seed, key));
	ASSERT_EQ(keyfile::public_text(key) + "\n", out);
	ASSERT_EQ(0, vpnctl(dir, "keygen '" + dir.file("other") + "'", again));
	ASSERT_TRUE(out != again);
}

TEST(keygen_failures)
{
	const test::TempDir dir;
	std::string out;

	test::write_text(dir.file("key"), "old");
	ASSERT_EQ(1, vpnctl(dir, "keygen '" + dir.file("key") + "'", out));
	ASSERT_EQ(std::string(), out);
	ASSERT_EQ(std::string("old"), test::read_text(dir.file("key")));
	ASSERT_EQ(1, vpnctl(dir, "keygen '" + dir.file("no/key") + "'", out));
}

TEST(import_installs_the_bundle)
{
	ImportSetup setup;
	crypto::SecretKey seed;

	ASSERT_EQ(0, vpnctl(setup.dir, setup.args, setup.out));
	ASSERT_EQ(3, snapshot(setup.etc).size());
	ASSERT_EQ(0600, mode_of(setup.etc + "/client_key"));
	ASSERT_EQ(0644, mode_of(setup.etc + "/known_hosts"));
	ASSERT_EQ(Err::ok, keyfile::load_seed(setup.etc + "/client_key", ::getuid(), seed));
	ASSERT_BYTES_EQ(make_bundle().seed.span(), seed.span());
	ASSERT_EQ(keyfile::known_host_text(make_bundle().server) + "\n",
	          test::read_text(setup.etc + "/known_hosts"));
	ASSERT_EQ(installed_conf(setup.etc), test::read_text(setup.etc + "/client.conf"));
}

TEST(import_points_client_conf_at_its_folder)
{
	ImportSetup setup;
	ini::Document conf;
	ini::Document made;

	// A relative folder is made absolute, because the client runs from /.
	const std::string command = "cd '" + setup.dir.file("") + "' && '" VPNCTL_PATH
	                            "' import alice.bundle --dir ./etc/ >/dev/null 2>&1";
	ASSERT_EQ(0, std::system(command.c_str()));
	ASSERT_EQ(Err::ok, conf.parse(test::read_text(setup.etc + "/client.conf")));
	ASSERT_EQ(Err::ok, made.parse(make_bundle().client_conf));
	ASSERT_EQ(setup.etc + "/client_key", conf.get("paths", "client_key").value_or(""));
	ASSERT_EQ(setup.etc + "/known_hosts", conf.get("paths", "known_hosts").value_or(""));

	// Everything else is as the server wrote it.
	for (const std::string_view key : { "control_socket", "state_file" })
	{
		ASSERT_EQ(made.get("paths", key).value_or("?"), conf.get("paths", key).value_or("!"));
	}
	ASSERT_EQ(made.get("server", "ip").value_or("?"), conf.get("server", "ip").value_or("!"));
}

TEST(import_replaces_the_known_hosts_line)
{
	ImportSetup setup;
	const std::string other = keyfile::known_host_text({ "10.0.0.1", { 1 } }) + "\n";
	const std::string old = keyfile::known_host_text({ "203.0.113.10", { 2 } }) + "\n";

	std::filesystem::create_directory(setup.etc);
	test::write_text(setup.etc + "/known_hosts", old + other);
	ASSERT_EQ(0, vpnctl(setup.dir, setup.args, setup.out));
	ASSERT_EQ(keyfile::known_host_text(make_bundle().server) + "\n" + other,
	          test::read_text(setup.etc + "/known_hosts"));
}

TEST(refused_import_changes_nothing)
{
	for (const std::string& name : { std::string("client.conf"), std::string("client_key"),
	                                 std::string("known_hosts") })
	{
		ImportSetup setup;

		std::filesystem::create_directory(setup.etc);
		test::write_text(setup.etc + "/" + name, "old text\n");
		const auto before = snapshot(setup.etc);
		ASSERT_EQ(1, vpnctl(setup.dir, setup.args, setup.out));
		ASSERT_TRUE(before == snapshot(setup.etc));
		// --force replaces files, but never a known_hosts it can't understand.
		const bool is_hosts = "known_hosts" == name;
		ASSERT_EQ(is_hosts ? 1 : 0, vpnctl(setup.dir, setup.args + " --force", setup.out));
		ASSERT_EQ(is_hosts, before == snapshot(setup.etc));
	}
}

TEST(failed_import_keeps_the_old_key)
{
	ImportSetup setup;

	std::filesystem::create_directories(setup.etc + "/client.conf");
	test::write_text(setup.etc + "/client_key", "old key\n", 0600);
	ASSERT_EQ(1, vpnctl(setup.dir, setup.args + " --force", setup.out));
	ASSERT_EQ(std::string("old key\n"), test::read_text(setup.etc + "/client_key"));
	ASSERT_TRUE(!std::filesystem::exists(setup.etc + "/known_hosts"));
}

TEST(import_refuses_a_dangling_known_hosts)
{
	ImportSetup setup;

	std::filesystem::create_directory(setup.etc);
	std::filesystem::create_symlink("missing", setup.etc + "/known_hosts");
	ASSERT_EQ(1, vpnctl(setup.dir, setup.args, setup.out));
	ASSERT_TRUE(!std::filesystem::exists(setup.etc + "/client_key"));
	ASSERT_TRUE(!std::filesystem::exists(setup.etc + "/client.conf"));
}

TEST(import_refuses_a_bad_bundle)
{
	ImportSetup setup;

	test::write_text(setup.dir.file("alice.bundle"), "junk");
	ASSERT_EQ(1, vpnctl(setup.dir, setup.args, setup.out));
	std::filesystem::remove(setup.dir.file("alice.bundle"));
	ASSERT_EQ(1, vpnctl(setup.dir, setup.args, setup.out));
	ASSERT_TRUE(!std::filesystem::exists(setup.etc));
}

TEST(usage_errors_exit_2)
{
	const test::TempDir dir;
	std::string out;

	for (const char* args :
	     { "", "frobnicate", "-s", "-s /tmp/x.sock", "keygen", "keygen a b", "keygen ''",
	       "keygen --help", "-s /tmp/x.sock keygen /nonexistent/k", "import", "import --force",
	       "import a b", "import a --dir", "import a --dir ''", "import a --dir --force",
	       "import a --wat", "-s /nonexistent/control.sock status",
	       "-s /nonexistent/control.sock watch" })
	{
		ASSERT_EQ(2, vpnctl(dir, args, out));
		ASSERT_EQ(std::string(), out);
	}
}

TEST(json_keygen)
{
	const test::TempDir dir;
	const std::string path = dir.file("client_key");
	crypto::SecretKey seed;
	crypto::PublicKey key{};
	std::string out;
	std::string err;

	ASSERT_EQ(0, vpnctl(dir, "--format=json keygen '" + path + "'", out, err));
	ASSERT_EQ(Err::ok, keyfile::load_seed(path, ::getuid(), seed));
	ASSERT_EQ(Err::ok, crypto::ed25519_public(seed, key));
	ASSERT_EQ("{\"public_key\":\"" + keyfile::public_text(key) + "\"}\n", out);
	ASSERT_EQ(std::string(), err);

	ASSERT_EQ(1, vpnctl(dir, "--format=json keygen '" + path + "'", out, err));
	ASSERT_EQ(R"({"error":"keygen_failed","text":"can't create )" + path +
	              ": it already exists\"}\n",
	          out);
	ASSERT_EQ(std::string(), err);
}

TEST(json_import)
{
	ImportSetup setup;
	std::string err;

	ASSERT_EQ(0, vpnctl(setup.dir, "--format=json " + setup.args, setup.out, err));
	ASSERT_EQ(R"({"name":"alice","dir":")" + setup.etc + "\"}\n", setup.out);
	ASSERT_EQ(std::string(), err);

	ASSERT_EQ(1, vpnctl(setup.dir, "--format=json " + setup.args, setup.out, err)); // no --force
	ASSERT_EQ(R"({"error":"import_failed","text":")" + setup.etc +
	              "/client.conf: already exists, use --force to replace it\"}\n",
	          setup.out);
	ASSERT_EQ(std::string(), err);

	ASSERT_EQ(0, vpnctl(setup.dir, setup.args + " --force", setup.out, err)); // text: unchanged
	ASSERT_EQ("imported alice into " + setup.etc + "\n", setup.out);
}

TEST(json_usage_errors)
{
	const test::TempDir dir;
	std::string out;
	std::string err;

	for (const char* args : { "--format=json", "--format=json frobnicate", "--format=json keygen",
	                          "--format=json -s /tmp/x.sock keygen /nonexistent/k",
	                          "--format=json import a --wat" })
	{
		ASSERT_EQ(2, vpnctl(dir, args, out, err));
		ASSERT_EQ(std::string(R"({"error":"usage","text":""})" "\n"), out);
		ASSERT_TRUE(err.starts_with("usage:\n"));
	}
}
