#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/log.hpp"

#include <regex>
#include <sstream>
#include <thread>

using namespace vpn;

namespace
{

std::vector<std::string> lines_of(const std::string& path)
{
	std::istringstream in(test::read_text(path));
	std::vector<std::string> lines;
	std::string line;

	while (std::getline(in, line))
	{
		lines.push_back(line);
	}
	return lines;
}

struct Unformattable
{
};

} // namespace

template <>
struct std::formatter<Unformattable> : std::formatter<int>
{
	static std::format_context::iterator format(const Unformattable& /*value*/,
	                                            std::format_context& /*context*/)
	{
		throw std::runtime_error("no text");
	}
};

TEST(line_format)
{
	const test::TempDir dir;
	const std::string path = dir.file("log");
	FileLogger logger(LogLevel::debug);

	ASSERT_EQ(Err::ok, logger.set_file(path));
	std::thread(
	    [&logger]
	    {
		    set_thread_name("net");
		    logger.debug("ctrl rx {} session={}", "PONG", 7);
	    })
	    .join();
	logger.warn("no name here");

	const std::vector<std::string> lines = lines_of(path);
	ASSERT_EQ(2, lines.size());
	ASSERT_TRUE(std::regex_match(
	    lines[0], std::regex(R"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ net debug ctrl rx PONG session=7)")));
	ASSERT_TRUE(lines[1].ends_with("Z ? warn no name here"));
}

TEST(level_and_file_change_at_runtime)
{
	const test::TempDir dir;
	FileLogger logger(LogLevel::warn);

	ASSERT_EQ(Err::ok, logger.set_file(dir.file("a")));
	logger.info("hidden");
	logger.error("shown 1");
	logger.set_level(LogLevel::debug);
	logger.debug("shown 2");
	ASSERT_EQ(Err::io, logger.set_file(dir.file("no/such/folder")));
	logger.info("shown 3");
	ASSERT_EQ(Err::ok, logger.set_file(dir.file("b")));
	logger.info("other file");
	ASSERT_EQ(3, lines_of(dir.file("a")).size());
	ASSERT_EQ(1, lines_of(dir.file("b")).size());
	ASSERT_EQ(Err::ok, logger.set_file(""));
	logger.info("this line belongs on stderr");
	ASSERT_EQ(1, lines_of(dir.file("b")).size());
}

TEST(a_message_stays_on_one_line)
{
	const test::TempDir dir;
	FileLogger logger;

	ASSERT_EQ(Err::ok, logger.set_file(dir.file("log")));
	set_thread_name("a-name-that-is-far-too-long");
	logger.info("fake\n2026 net info \x1b[31mentry");
	logger.info("{}", std::string(5000, 'x'));
	logger.write(LogLevel::info, std::string(5000, 'y'));
	logger.info("{}", Unformattable{});

	const std::vector<std::string> lines = lines_of(dir.file("log"));
	ASSERT_EQ(4, lines.size());
	ASSERT_TRUE(lines[0].ends_with(" a-name-that-is- info fake 2026 net info  [31mentry"));
	ASSERT_TRUE(lines[1].ends_with(" info " + std::string(Logger::MAX_MESSAGE, 'x')));
	ASSERT_TRUE(lines[2].ends_with(" info " + std::string(Logger::MAX_MESSAGE, 'y')));
	ASSERT_TRUE(lines[3].ends_with(" info (a log message could not be formatted)"));
}

TEST(lines_from_two_threads_stay_whole)
{
	constexpr int COUNT = 2000;
	const test::TempDir dir;
	const std::string padding(100, '.');
	FileLogger logger;

	ASSERT_EQ(Err::ok, logger.set_file(dir.file("log")));
	const auto run = [&](const char* name)
	{
		set_thread_name(name);
		for (int i = 0; COUNT > i; ++i)
		{
			logger.info("{} {} {}", name, i, padding);
		}
	};
	{
		const std::jthread alpha(run, "alpha");
		const std::jthread beta(run, "beta");
	}

	int next_alpha = 0;
	int next_beta = 0;
	for (const std::string& line : lines_of(dir.file("log")))
	{
		const bool is_alpha = std::string::npos != line.find("Z alpha ");
		const std::string name = is_alpha ? "alpha" : "beta";
		int& next = is_alpha ? next_alpha : next_beta;

		ASSERT_EQ(std::format(" {} info {} {} {}", name, name, next, padding), line.substr(20));
		++next;
	}
	ASSERT_EQ(COUNT, next_alpha);
	ASSERT_EQ(COUNT, next_beta);
}

TEST(level_names)
{
	ASSERT_TRUE(LogLevel::error == parse_log_level("error"));
	ASSERT_TRUE(LogLevel::warn == parse_log_level("warn"));
	ASSERT_TRUE(LogLevel::info == parse_log_level("info"));
	ASSERT_TRUE(LogLevel::debug == parse_log_level("debug"));
	ASSERT_TRUE(!parse_log_level("verbose").has_value());
	ASSERT_TRUE(!parse_log_level("").has_value());
}
