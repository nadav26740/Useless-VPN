#include "vpn/client/prompt.hpp"

#include "vpn/keyfile.hpp"
#include "vpn/values.hpp"

#include <array>
#include <cerrno>
#include <poll.h>
#include <unistd.h>
#include <utility>

namespace vpn::client
{

namespace
{

constexpr std::size_t MAX_ANSWER = 64;
constexpr int MAX_DROPPED_READS = 64;
constexpr std::string_view RETRY = "Please type 'yes' or 'no': ";

std::string_view trimmed(std::string_view text) noexcept
{
	constexpr std::string_view BLANKS = " \t\r";
	const std::size_t begin = text.find_first_not_of(BLANKS);

	if (std::string_view::npos == begin)
	{
		return {};
	}
	return text.substr(begin, text.find_last_not_of(BLANKS) - begin + 1);
}

} // namespace

std::string fingerprint_question(const TunConfig::Ip4& server, const crypto::PublicKey& key)
{
	return "The authenticity of server '" + values::to_text(server) +
	       "' can't be established.\nED25519 key fingerprint is " + keyfile::fingerprint(key) +
	       ".\nAre you sure you want to continue connecting (yes/no)? ";
}

TtyPrompt::TtyPrompt(loop::EventLoop& loop, int in_fd, int out_fd)
    : loop_(loop), in_fd_(in_fd), out_fd_(out_fd)
{
}

Err TtyPrompt::ask(const TunConfig::Ip4& server, const crypto::PublicKey& key, PromptDone done)
{
	if (pending())
	{
		return Err::busy;
	}
	poll_ = loop::make_handle<uv_poll_t>([this](uv_poll_t* poll)
	                                     { return uv_poll_init(loop_.get(), poll, in_fd_); });
	if (nullptr == poll_)
	{
		return Err::io;
	}
	poll_->data = this;
	if (0 != uv_poll_start(poll_.get(), UV_READABLE,
	                       [](uv_poll_t* poll, int /*status*/, int /*events*/) noexcept
	                       { static_cast<TtyPrompt*>(poll->data)->on_readable(); }))
	{
		poll_.reset();
		return Err::io;
	}
	line_.clear();
	discarding_ = false;
	done_ = std::move(done);
	drop_typed_ahead();
	say(fingerprint_question(server, key));
	return Err::ok;
}

void TtyPrompt::cancel() noexcept
{
	poll_.reset();
	done_ = nullptr;
}

bool TtyPrompt::pending() const noexcept
{
	return nullptr != done_;
}

/** @brief Reads what's there. One read, so a blocking terminal never blocks the loop. */
void TtyPrompt::on_readable() noexcept
{
	std::array<char, 256> chunk{};
	const ssize_t size = ::read(in_fd_, chunk.data(), chunk.size());

	if (0 > size && (EAGAIN == errno || EINTR == errno))
	{
		return;
	}
	if (0 >= size)
	{
		finish(false); // end of input, or the terminal is gone
		return;
	}
	for (const char c : std::string_view(chunk.data(), static_cast<std::size_t>(size)))
	{
		if ('\n' == c)
		{
			if (discarding_)
			{
				discarding_ = false;
				say(RETRY);
				continue;
			}
			std::string line = std::move(line_);

			line_.clear();
			if (on_line(line))
			{
				return; // answered: the prompt may be gone, so touch nothing
			}
		}
		else if (!discarding_ && MAX_ANSWER <= line_.size())
		{
			discarding_ = true;
			line_.clear();
		}
		else if (!discarding_)
		{
			line_ += c;
		}
	}
}

/** @return true when the line answered the question. Then the prompt may be gone. */
bool TtyPrompt::on_line(std::string_view line) noexcept
{
	const std::string_view answer = trimmed(line);

	if ("yes" == answer || "no" == answer)
	{
		finish("yes" == answer);
		return true;
	}
	say(RETRY);
	return false;
}

/** @brief Reads and drops whatever input is already waiting, without blocking. */
void TtyPrompt::drop_typed_ahead() const noexcept
{
	std::array<char, 256> chunk{};
	pollfd wait{ in_fd_, POLLIN, 0 };

	for (int i = 0; MAX_DROPPED_READS > i && 1 == ::poll(&wait, 1, 0) && 0 != (wait.revents & POLLIN);
	     ++i)
	{
		if (0 >= ::read(in_fd_, chunk.data(), chunk.size()))
		{
			return; // end of input: on_readable() sees it again and rejects
		}
	}
}

void TtyPrompt::finish(bool accepted) noexcept
{
	const PromptDone done = std::move(done_);

	done_ = nullptr;
	poll_.reset();
	done(accepted); // last: it may destroy the prompt
}

void TtyPrompt::say(std::string_view text) const noexcept
{
	while (!text.empty())
	{
		const ssize_t written = ::write(out_fd_, text.data(), text.size());

		if (0 > written && EINTR == errno)
		{
			continue;
		}
		if (0 >= written)
		{
			return; // nobody can read it: the answer still decides
		}
		text.remove_prefix(static_cast<std::size_t>(written));
	}
}

ControlSocketPrompt::ControlSocketPrompt(std::function<void(std::string_view text)> broadcast)
    : broadcast_(std::move(broadcast))
{
}

Err ControlSocketPrompt::ask(const TunConfig::Ip4& server, const crypto::PublicKey& key,
                             PromptDone done)
{
	if (pending())
	{
		return Err::busy;
	}
	event_ = "fingerprint " + values::to_text(server) + " " + keyfile::fingerprint(key);
	done_ = std::move(done);
	broadcast_(event_);
	return Err::ok;
}

void ControlSocketPrompt::cancel() noexcept
{
	done_ = nullptr;
}

bool ControlSocketPrompt::pending() const noexcept
{
	return nullptr != done_;
}

Err ControlSocketPrompt::answer(bool accepted)
{
	if (!pending())
	{
		return Err::again;
	}
	const PromptDone done = std::move(done_);

	done_ = nullptr;
	done(accepted);
	return Err::ok;
}

std::optional<std::string> ControlSocketPrompt::event_text() const
{
	return pending() ? std::optional(event_) : std::nullopt;
}

} // namespace vpn::client
