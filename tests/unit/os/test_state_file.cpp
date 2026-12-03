#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/os/state_file.hpp"

#include <filesystem>
#include <sys/stat.h>

using namespace vpn;

namespace
{

/** @brief Records the server's usual changes. */
void record_server(os::StateFile& state)
{
	ASSERT_EQ(Err::ok, state.record("network", "tun_created", "vpns0"));
	ASSERT_EQ(Err::ok, state.record("network", "ipv4_forward_old", "0"));
	ASSERT_EQ(Err::ok, state.record("network", "nat_table", "useless_vpn_nat"));
}

/** @brief Undoes everything, except one key that fails. @return The keys, in the order seen. */
std::string undo(os::StateFile& state, Err expected, std::string_view failing = "")
{
	std::string order;

	ASSERT_EQ(expected, state.undo_all(
	                        [&](const os::StateFile::Entry& entry)
	                        {
		                        order += entry.key + " ";
		                        return (failing == entry.key) ? Err::io : Err::ok;
	                        }));
	return order;
}

} // namespace

TEST(record_writes_the_file_at_once)
{
	const test::TempDir dir;
	os::StateFile state(dir.file("state"));
	struct stat info = {};

	record_server(state);
	ASSERT_EQ("[network]\ntun_created = vpns0\nipv4_forward_old = 0\nnat_table = useless_vpn_nat\n",
	          test::read_text(dir.file("state")));
	ASSERT_EQ(0, ::stat(dir.file("state").c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U);
	ASSERT_EQ(Err::ok, state.record("network", "ipv4_forward_old", "1"));
	ASSERT_EQ("1", state.get("network", "ipv4_forward_old").value_or(""));
	ASSERT_EQ("ipv4_forward_old", state.entries()[1].key);
	ASSERT_TRUE(!state.get("dns", "ipv4_forward_old").has_value());
}

TEST(reload_and_undo_newest_first)
{
	const test::TempDir dir;
	os::StateFile crashed(dir.file("state"));
	os::StateFile state(dir.file("state"));

	ASSERT_EQ(Err::ok, crashed.record("network", "tun_created", "tun0"));
	ASSERT_EQ(Err::ok, crashed.record("dns", "symlink_target", "../run/resolve/stub.conf"));
	ASSERT_EQ(Err::ok, crashed.record("dns", "mode", "symlink"));
	ASSERT_EQ(Err::ok, crashed.record("network", "ipv6_mode", "routed"));
	ASSERT_EQ(Err::ok, state.load());
	ASSERT_EQ(4, state.entries().size());
	ASSERT_EQ("../run/resolve/stub.conf", state.get("dns", "symlink_target").value_or(""));
	ASSERT_EQ("ipv6_mode mode symlink_target tun_created ", undo(state, Err::ok));
	ASSERT_TRUE(state.entries().empty());
	ASSERT_TRUE(!std::filesystem::exists(dir.file("state")));
}

TEST(a_failed_undo_keeps_its_entry)
{
	const test::TempDir dir;
	os::StateFile state(dir.file("state"));
	os::StateFile next(dir.file("state"));

	record_server(state);
	ASSERT_EQ("nat_table ipv4_forward_old tun_created ",
	          undo(state, Err::io, "ipv4_forward_old"));
	ASSERT_EQ(Err::ok, next.load());
	ASSERT_EQ(1, next.entries().size());
	ASSERT_EQ("ipv4_forward_old ", undo(next, Err::ok));
}

TEST(missing_and_empty_files_are_clean)
{
	const test::TempDir dir;
	os::StateFile state(dir.file("state"));

	ASSERT_EQ(Err::ok, state.load());
	test::write_text(dir.file("state"), "");
	ASSERT_EQ(Err::ok, state.load());
	ASSERT_TRUE(state.entries().empty());
	ASSERT_EQ(Err::ok, state.clear());
	ASSERT_EQ(Err::ok, state.clear());
	ASSERT_EQ(Err::ok, state.forget("network", "nothing"));
	ASSERT_EQ(Err::io, os::StateFile(dir.file("")).load());
}

TEST(damaged_files_give_what_is_left)
{
	const test::TempDir dir;
	os::StateFile state(dir.file("state"));

	test::write_text(dir.file("state"), "[network]\ntun_created = tun0   ; note\ndef1_rou");
	ASSERT_EQ(Err::ok, state.load()); // the last change was never made
	ASSERT_EQ(1, state.entries().size());
	ASSERT_EQ("tun0", state.entries()[0].value);
	test::write_text(dir.file("state"), "lost = 1\n[network]\n%%%\n\ntun_created = tun0\n");
	ASSERT_EQ(Err::protocol, state.load());
	ASSERT_EQ(1, state.entries().size());
	test::write_text(dir.file("state"), "[network]\na = 1\n[dn%\nmode = file\n[dns]\nb = 2\n");
	ASSERT_EQ(Err::protocol, state.load());
	ASSERT_EQ(2, state.entries().size()); // mode isn't taken for a network entry
	ASSERT_EQ("2", state.get("dns", "b").value_or(""));
}

TEST(a_failed_record_changes_nothing)
{
	const test::TempDir dir;
	os::StateFile state(dir.file("no/such/folder"));

	ASSERT_EQ(Err::io, state.record("network", "tun_created", "tun0"));
	ASSERT_EQ(Err::invalid, state.record("network", "tun_created", "two\nlines"));
	ASSERT_EQ(Err::invalid, state.record("network", "bad key", "x"));
	ASSERT_TRUE(state.entries().empty());
	ASSERT_EQ(Err::io, state.keep_open());
}

TEST(rewrite_through_a_kept_descriptor)
{
	const test::TempDir dir;
	const std::string path = dir.file("state");
	os::StateFile state(path);

	ASSERT_EQ(Err::ok, state.keep_open());
	record_server(state);
	// Like after the privilege drop, the path can't be used any more.
	std::filesystem::rename(path, dir.file("moved"));
	ASSERT_EQ(Err::ok, state.forget("network", "tun_created"));
	ASSERT_EQ("[network]\nipv4_forward_old = 0\nnat_table = useless_vpn_nat\n",
	          test::read_text(dir.file("moved")));
	ASSERT_EQ("nat_table ipv4_forward_old ", undo(state, Err::ok));
	ASSERT_EQ("", test::read_text(dir.file("moved")));
	ASSERT_TRUE(!std::filesystem::exists(path));
}
