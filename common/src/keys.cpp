#include "vpn/keys.hpp"

#include "vpn/protocol.hpp"

#include <algorithm>
#include <string_view>
#include <utility>
#include <vector>

namespace vpn
{

namespace
{

/** @brief HKDF-Expand(prk, label || key_id, 32). */
Err expand(const crypto::SecretKey& prk, std::string_view label, std::uint8_t key_id,
           crypto::SecretKey& out)
{
	std::vector<std::uint8_t> info(label.begin(), label.end());

	info.push_back(key_id);
	return crypto::hkdf_expand(prk, info, out.span());
}

} // namespace

SessionKeys::SessionKeys(Role role) noexcept : role_(role)
{
}

/** @brief Creates one generation of keys. @return nullptr when a cryptographic operation fails. */
std::unique_ptr<SessionKeys::Generation> SessionKeys::derive(const crypto::SecretKey& prk,
                                                             std::uint8_t key_id) const
{
	const bool client = Role::client == role_;
	auto keys = std::make_unique<Generation>();

	keys->key_id = key_id;
	if (Err::ok != expand(prk, proto::LABEL_C2S, key_id, keys->c2s) ||
	    Err::ok != expand(prk, proto::LABEL_S2C, key_id, keys->s2c))
	{
		return nullptr;
	}
	keys->send = crypto::Aead::create(client ? keys->c2s : keys->s2c);
	keys->receive = crypto::Aead::create(client ? keys->s2c : keys->c2s);
	if (nullptr == keys->send || nullptr == keys->receive)
	{
		return nullptr;
	}
	return keys;
}

Err SessionKeys::install_initial(const crypto::SecretKey& exporter_secret)
{
	if (nullptr != current_)
	{
		return Err::invalid;
	}
	current_ = derive(exporter_secret, 0);
	return (nullptr == current_) ? Err::crypto : Err::ok;
}

Err SessionKeys::rekey(const crypto::SecretKey& shared, std::uint8_t new_key_id)
{
	SecretBytes<2 * crypto::KEY_SIZE> old_keys;
	crypto::Hash salt{};
	crypto::SecretKey prk;

	if (nullptr == current_ || static_cast<std::uint8_t>(current_->key_id + 1) != new_key_id)
	{
		return Err::invalid;
	}
	if (Role::server == role_ && rekey_unconfirmed())
	{
		return Err::busy;
	}
	std::ranges::copy(current_->c2s.span(), old_keys.data());
	std::ranges::copy(current_->s2c.span(), old_keys.data() + crypto::KEY_SIZE);
	const bool extracted = Err::ok == crypto::sha256(old_keys.span(), salt) &&
	                       Err::ok == crypto::hkdf_extract(salt, shared.span(), prk);

	wipe(salt);
	if (!extracted)
	{
		return Err::crypto;
	}
	auto next = derive(prk, new_key_id);

	if (nullptr == next)
	{
		return Err::crypto;
	}
	previous_ = std::exchange(current_, std::move(next));
	previous_expires_ms_.reset();
	return Err::ok;
}

/** @brief The keys used for sending, or nullptr when there are none. */
SessionKeys::Generation* SessionKeys::sending() const noexcept
{
	return (Role::server == role_ && rekey_unconfirmed()) ? previous_.get() : current_.get();
}

/** @brief The installed keys with this key_id, or nullptr. */
SessionKeys::Generation* SessionKeys::find(std::uint8_t key_id) const noexcept
{
	if (nullptr != current_ && key_id == current_->key_id)
	{
		return current_.get();
	}
	return (nullptr != previous_ && key_id == previous_->key_id) ? previous_.get() : nullptr;
}

Err SessionKeys::next_send(SendKey& out) noexcept
{
	Generation* const keys = sending();

	if (nullptr == keys)
	{
		return Err::invalid;
	}
	if (proto::COUNTER_HARD_LIMIT <= keys->send_counter)
	{
		return Err::closed;
	}
	out = { keys->send.get(), keys->key_id, keys->send_counter };
	++keys->send_counter;
	return Err::ok;
}

crypto::Aead* SessionKeys::receive_key(std::uint8_t key_id, std::uint64_t counter,
                                       std::uint64_t now_ms) noexcept
{
	expire(now_ms);
	const Generation* const keys = find(key_id);

	return (nullptr != keys && keys->window.check(counter)) ? keys->receive.get() : nullptr;
}

void SessionKeys::packet_authenticated(std::uint8_t key_id, std::uint64_t counter,
                                       std::uint64_t now_ms) noexcept
{
	Generation* const keys = find(key_id);

	if (nullptr == keys)
	{
		return;
	}
	keys->window.update(counter);
	if (current_.get() == keys && rekey_unconfirmed())
	{
		previous_expires_ms_ = now_ms + proto::KEY_GRACE_MS;
	}
}

void SessionKeys::expire(std::uint64_t now_ms) noexcept
{
	if (previous_expires_ms_ && *previous_expires_ms_ <= now_ms)
	{
		previous_.reset();
		previous_expires_ms_.reset();
	}
}

std::uint8_t SessionKeys::key_id() const noexcept
{
	return (nullptr == current_) ? std::uint8_t{ 0 } : current_->key_id;
}

bool SessionKeys::rekey_unconfirmed() const noexcept
{
	return nullptr != previous_ && !previous_expires_ms_;
}

bool SessionKeys::needs_rekey() const noexcept
{
	return nullptr != current_ &&
	       proto::REKEY_COUNTER_THRESHOLD <=
	           std::max(current_->send_counter, current_->window.highest());
}

#ifdef VPN_TEST_MODE
void SessionKeys::set_send_counter_for_test(std::uint64_t counter) noexcept
{
	sending()->send_counter = counter;
}
#endif

} // namespace vpn
