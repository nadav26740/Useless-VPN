#include "test_main.hpp"
#include "vpn/client/prompt.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/unique_fd.hpp"

#include <algorithm>
#include <array>
#include <fcntl.h>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <vector>

using namespace vpn;
using client::ControlSocketPrompt;
using client::TtyPrompt;

namespace
{

constexpr TunConfig::Ip4 SERVER{ 203, 0, 113, 10 };

crypto::PublicKey key_of(std::uint8_t value)
{
	crypto::PublicKey key{};

	std::ranges::fill(key, value);
	return key;
}

/** A fake terminal: two pipes and the main loop. */
struct Terminal
{
	loop::EventLoop loop;
	UniqueFd in_read;
	UniqueFd in_write;
	UniqueFd out_read;
	UniqueFd out_write;
	std::optional<bool> answer;

	Terminal()
	{
		std::array<int, 2> in{};
		std::array<int, 2> out{};

		EXPECT_EQ(0, ::pipe2(in.data(), O_CLOEXEC));
		EXPECT_EQ(0, ::pipe2(out.data(), O_CLOEXEC | O_NONBLOCK));
		in_read.reset(in[0]);
		in_write.reset(in[1]);
		out_read.reset(out[0]);
		out_write.reset(out[1]);
	}

	client::PromptDone done()
	{
		return [this](bool accepted) { answer = accepted; };
	}

	void type(std::string_view text)
	{
		EXPECT_EQ(static_cast<ssize_t>(text.size()), ::write(in_write.get(), text.data(), text.size()));
		spin();
	}

	void spin()
	{
		for (int i = 0; 5 > i; ++i)
		{
			(void)uv_run(loop.get(), UV_RUN_NOWAIT);
		}
	}

	std::string shown()
	{
		std::string text(4096, '\0');
		const ssize_t size = ::read(out_read.get(), text.data(), text.size());

		text.resize((0 < size) ? static_cast<std::size_t>(size) : 0);
		return text;
	}
};

std::size_t count_of(const std::string& text, std::string_view part)
{
	std::size_t count = 0;

	for (std::size_t at = text.find(part); std::string::npos != at; at = text.find(part, at + 1))
	{
		++count;
	}
	return count;
}

} // namespace

TEST(the_question_names_the_server_and_its_fingerprint)
{
	const std::string question = client::fingerprint_question(SERVER, key_of(1));

	ASSERT_TRUE(std::string::npos != question.find("'203.0.113.10'"));
	ASSERT_TRUE(std::string::npos != question.find(keyfile::fingerprint(key_of(1))));
	ASSERT_TRUE(question.ends_with("(yes/no)? "));
}

TEST(yes_accepts)
{
	Terminal tty;
	TtyPrompt prompt(tty.loop, tty.in_read.get(), tty.out_write.get());

	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), tty.done()));
	ASSERT_TRUE(prompt.pending());
	ASSERT_TRUE(tty.shown() == client::fingerprint_question(SERVER, key_of(1)));
	tty.type("y");
	ASSERT_TRUE(!tty.answer); // half an answer
	tty.type("es\n");
	ASSERT_TRUE(tty.answer && *tty.answer);
	ASSERT_TRUE(!prompt.pending());
}

TEST(other_answers_ask_again_until_no)
{
	Terminal tty;
	TtyPrompt prompt(tty.loop, tty.in_read.get(), tty.out_write.get());

	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), tty.done()));
	tty.type("maybe\nYES\n\n" + std::string(500, 'y') + "\n");
	ASSERT_TRUE(!tty.answer);
	ASSERT_EQ(4U, count_of(tty.shown(), "Please type 'yes' or 'no': "));
	tty.type("  no \r\nyes\n"); // the rest after the answer is ignored
	ASSERT_TRUE(tty.answer && !*tty.answer);
}

TEST(end_of_input_rejects)
{
	Terminal tty;
	TtyPrompt prompt(tty.loop, tty.in_read.get(), tty.out_write.get());

	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), tty.done()));
	tty.type("ye");
	tty.in_write.reset();
	tty.spin();
	ASSERT_TRUE(tty.answer && !*tty.answer);
}

TEST(one_question_at_a_time_and_cancel_drops_it)
{
	Terminal tty;
	TtyPrompt prompt(tty.loop, tty.in_read.get(), tty.out_write.get());

	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), tty.done()));
	ASSERT_EQ(Err::busy, prompt.ask(SERVER, key_of(2), tty.done()));
	prompt.cancel();
	ASSERT_TRUE(!prompt.pending());
	tty.type("yes\n");
	ASSERT_TRUE(!tty.answer);

	// Asked again, it drops the old "yes" and reads only what comes after.
	(void)tty.shown();
	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), tty.done()));
	tty.type("no\n");
	ASSERT_TRUE(tty.answer && !*tty.answer);
}

TEST(the_answer_may_destroy_the_prompt)
{
	Terminal tty;
	auto prompt = std::make_unique<TtyPrompt>(tty.loop, tty.in_read.get(), tty.out_write.get());
	bool answered = false;

	ASSERT_EQ(Err::ok, prompt->ask(SERVER, key_of(1),
	                               [&](bool accepted)
	                               {
		                               answered = accepted;
		                               prompt.reset();
	                               }));
	tty.type("yes\nno\n");
	ASSERT_TRUE(answered && nullptr == prompt);
}

TEST(an_unpollable_input_fails_to_ask)
{
	Terminal tty;
	TtyPrompt prompt(tty.loop, -1, tty.out_write.get());

	ASSERT_EQ(Err::io, prompt.ask(SERVER, key_of(1), tty.done()));
	ASSERT_TRUE(!prompt.pending());
}

TEST(the_control_socket_prompt_sends_an_event_and_takes_the_answer)
{
	std::vector<std::string> events;
	ControlSocketPrompt prompt([&](std::string_view text) { events.emplace_back(text); });
	std::optional<bool> answer;

	ASSERT_EQ(Err::again, prompt.answer(true));
	ASSERT_TRUE(!prompt.event_text());
	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), [&](bool accepted) { answer = accepted; }));
	ASSERT_EQ(1U, events.size());
	ASSERT_TRUE("fingerprint 203.0.113.10 " + keyfile::fingerprint(key_of(1)) == events[0]);
	ASSERT_TRUE(events[0] == prompt.event_text().value_or(""));
	ASSERT_EQ(Err::busy, prompt.ask(SERVER, key_of(2), [](bool) {}));
	ASSERT_TRUE(!answer);

	ASSERT_EQ(Err::ok, prompt.answer(true));
	ASSERT_TRUE(answer && *answer);
	ASSERT_EQ(Err::again, prompt.answer(false));
	ASSERT_TRUE(!prompt.event_text());

	ASSERT_EQ(Err::ok, prompt.ask(SERVER, key_of(1), [&](bool accepted) { answer = accepted; }));
	prompt.cancel();
	ASSERT_EQ(Err::again, prompt.answer(false));
	ASSERT_TRUE(*answer); // unchanged
}
