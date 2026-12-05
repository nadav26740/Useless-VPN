/**
 * @file prompt.hpp
 * @brief Asking the user to trust an unknown server (decision C8, SRD/docs/03-client-architecture.md
 *        §1).
 *
 * On a TTY the question is asked there. Otherwise it goes out as `EVENT fingerprint` on the control
 * socket, and `fingerprint accept|reject` answers it.
 */
#ifndef VPN_CLIENT_PROMPT_HPP
#define VPN_CLIENT_PROMPT_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/tun_config.hpp"

#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace vpn::client
{

/** Gets the answer: true when the user trusts the key. */
using PromptDone = std::function<void(bool accepted)>;

/** Asks the user about a server's key. Runs on the main thread. */
class IFingerprintPrompt
{
public:
	IFingerprintPrompt() = default;
	virtual ~IFingerprintPrompt() = default;
	IFingerprintPrompt(const IFingerprintPrompt&) = delete;
	IFingerprintPrompt& operator=(const IFingerprintPrompt&) = delete;

	/**
	 * @brief Asks about a key. done is called exactly once, later, unless cancel() comes first. It
	 *        may destroy the prompt.
	 * @param server Server IPv4.
	 * @param key The key the server presented.
	 * @param done Gets the answer.
	 * @return Err::ok; Err::busy while another question is open; Err::io when it can't be asked.
	 */
	virtual Err ask(const TunConfig::Ip4& server, const crypto::PublicKey& key, PromptDone done) = 0;

	/** @brief Drops an open question without an answer, e.g. on termination. */
	virtual void cancel() noexcept = 0;

	/** @return Whether a question is open. */
	[[nodiscard]] virtual bool pending() const noexcept = 0;
};

/**
 * @brief The TTY question, in the style of OpenSSH.
 * @param server Server IPv4.
 * @param key The key the server presented.
 * @return The text, ending in "(yes/no)? ".
 */
[[nodiscard]] std::string fingerprint_question(const TunConfig::Ip4& server,
                                               const crypto::PublicKey& key);

/**
 * Asks on a terminal. "yes" accepts, "no" or end of input rejects. Anything typed before the
 * question is dropped, so an old "yes" never accepts a new key.
 */
class TtyPrompt final : public IFingerprintPrompt
{
public:
	/**
	 * @param loop The main loop. Must outlive the prompt.
	 * @param in_fd Where answers come from, normally STDIN_FILENO. Not owned.
	 * @param out_fd Where the question goes, normally STDERR_FILENO. Not owned.
	 */
	TtyPrompt(loop::EventLoop& loop, int in_fd, int out_fd);

	Err ask(const TunConfig::Ip4& server, const crypto::PublicKey& key, PromptDone done) override;
	void cancel() noexcept override;
	[[nodiscard]] bool pending() const noexcept override;

private:
	void on_readable() noexcept;
	bool on_line(std::string_view line) noexcept;
	void drop_typed_ahead() const noexcept;
	void finish(bool accepted) noexcept;
	void say(std::string_view text) const noexcept;

	loop::EventLoop& loop_;
	int in_fd_;
	int out_fd_;
	loop::HandlePtr<uv_poll_t> poll_;
	PromptDone done_;
	std::string line_;
	bool discarding_ = false; // the line got too long: skip to its end
};

/** Asks through the control socket. */
class ControlSocketPrompt final : public IFingerprintPrompt
{
public:
	/** @param broadcast Sends `EVENT <text>` to the subscribed clients. */
	explicit ControlSocketPrompt(std::function<void(std::string_view text)> broadcast);

	Err ask(const TunConfig::Ip4& server, const crypto::PublicKey& key, PromptDone done) override;
	void cancel() noexcept override;
	[[nodiscard]] bool pending() const noexcept override;

	/**
	 * @brief Answers the open question, for `fingerprint accept|reject`.
	 * @param accepted Whether the user trusts the key.
	 * @return Err::ok, or Err::again when no question is open (`ERR no_pending_fingerprint`).
	 */
	Err answer(bool accepted);

	/** @return The open question's event text, to show a client that subscribes later. */
	[[nodiscard]] std::optional<std::string> event_text() const;

private:
	std::function<void(std::string_view text)> broadcast_;
	PromptDone done_;
	std::string event_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_PROMPT_HPP
