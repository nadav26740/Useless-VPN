#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/atomic_file.hpp"
#include "vpn/bytes.hpp"
#include "vpn/error.hpp"
#include "vpn/unique_fd.hpp"

#include <array>
#include <fcntl.h>
#include <filesystem>
#include <sys/stat.h>

using namespace vpn;

TEST(error_names)
{
	ASSERT_EQ(std::string("ok"), to_string(Err::ok));
	ASSERT_EQ(std::string("try again"), to_string(Err::again));
	ASSERT_EQ(std::string("unknown error"), to_string(static_cast<Err>(99)));
}

TEST(bytes_round_trip_big_endian)
{
	std::array<std::uint8_t, 8> b{};

	bytes::put(b.data(), std::uint16_t{ 0x0102 });
	ASSERT_EQ(1, b[0]);
	ASSERT_EQ(2, b[1]);
	ASSERT_EQ(0x0102, bytes::get<std::uint16_t>(b.data()));
	bytes::put(b.data(), std::uint32_t{ 0xFFEEDDCC });
	ASSERT_EQ(0xFF, b[0]);
	ASSERT_EQ(0xFFEEDDCC, bytes::get<std::uint32_t>(b.data()));
	bytes::put(b.data(), std::uint64_t{ 0x0123456789ABCDEF });
	ASSERT_EQ(0x01, b[0]);
	ASSERT_EQ(0xEF, b[7]);
	ASSERT_EQ(0x0123456789ABCDEF, bytes::get<std::uint64_t>(b.data()));
}

TEST(unique_fd_closes_once)
{
	UniqueFd a(::open("/dev/null", O_RDONLY | O_CLOEXEC));
	const int raw = a.get();

	ASSERT_TRUE(static_cast<bool>(a));
	UniqueFd b(std::move(a));
	ASSERT_EQ(raw, b.get());
	b.reset();
	ASSERT_EQ(-1, b.get());
	ASSERT_EQ(-1, ::fcntl(raw, F_GETFD));
}

TEST(file_write_then_read)
{
	const test::TempDir dir;
	const std::string path = dir.file("conf");
	struct stat info = {};
	std::string text;

	ASSERT_EQ(Err::ok, file::write(path, "hello\n", 0600));
	ASSERT_EQ(Err::ok, file::read(path, 100, text));
	ASSERT_EQ(std::string("hello\n"), text);
	ASSERT_EQ(0, ::stat(path.c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U);
	ASSERT_EQ(Err::ok, file::write(path, "bye", 0644));
	ASSERT_EQ(std::string("bye"), test::read_text(path));
}

TEST(file_write_keeps_symlinks_and_leaves_no_temp_files)
{
	const test::TempDir dir;
	std::size_t count = 0;

	test::write_text(dir.file("real"), "old");
	std::filesystem::create_symlink("real", dir.file("link"));
	ASSERT_EQ(Err::ok, file::write(dir.file("link"), "new", 0644));
	ASSERT_TRUE(std::filesystem::is_symlink(dir.file("link")));
	ASSERT_EQ(std::string("new"), test::read_text(dir.file("real")));
	for ([[maybe_unused]] const auto& entry : std::filesystem::directory_iterator(dir.file("")))
	{
		++count;
	}
	ASSERT_EQ(2, count);
}

TEST(file_write_creates_the_target_of_a_dangling_symlink)
{
	const test::TempDir dir;

	std::filesystem::create_symlink("real", dir.file("link"));
	ASSERT_EQ(Err::ok, file::write(dir.file("link"), "new", 0600));
	ASSERT_TRUE(std::filesystem::is_symlink(dir.file("link")));
	ASSERT_EQ(std::string("new"), test::read_text(dir.file("real")));
	std::filesystem::create_symlink("loop", dir.file("loop"));
	ASSERT_EQ(Err::io, file::write(dir.file("loop"), "new", 0600));
}

TEST(file_failures)
{
	const test::TempDir dir;
	std::string text = "unchanged";

	test::write_text(dir.file("big"), std::string(11, 'x'));
	ASSERT_EQ(Err::io, file::read(dir.file("big"), 10, text));
	ASSERT_EQ(Err::io, file::read(dir.file("missing"), 10, text));
	ASSERT_EQ(Err::io, file::read(dir.file(""), 10, text));
	ASSERT_EQ(std::string("unchanged"), text);
	ASSERT_EQ(Err::ok, file::read(dir.file("big"), 11, text));
	ASSERT_EQ(Err::io, file::write(dir.file("no/such/folder"), "x", 0600));
}
