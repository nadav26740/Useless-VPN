#include "vpn/control_msg.hpp"

#include "vpn/bytes.hpp"

#include <algorithm>
#include <concepts>
#include <optional>
#include <string_view>
#include <utility>

namespace vpn::ctrl
{

namespace
{

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

constexpr std::size_t HEADER_SIZE = 7; // type, request_id, payload_len
constexpr std::size_t KEY_PAYLOAD_SIZE = 1 + std::tuple_size_v<PublicKey>;
constexpr std::size_t ERROR_PREFIX_SIZE = 3;
constexpr std::size_t MAX_ERROR_TEXT = 255;

constexpr std::array TYPES{ Type::heartbeat,        Type::pong,
	                        Type::tun_config,       Type::rekey,
	                        Type::rekey_ack,        Type::udp_register,
	                        Type::udp_register_ack, Type::udp_probe,
	                        Type::udp_probe_pong,   Type::fallback_notice,
	                        Type::error,            Type::close };
static_assert(std::variant_size_v<Body> == TYPES.size());

template <std::unsigned_integral T>
void append(Bytes& out, T value)
{
	std::array<std::uint8_t, sizeof(T)> raw{};

	bytes::put(raw.data(), value);
	out.insert(out.end(), raw.begin(), raw.end());
}

void append_key(Bytes& out, std::uint8_t new_key_id, const PublicKey& eph_pub)
{
	out.push_back(new_key_id);
	out.insert(out.end(), eph_pub.begin(), eph_pub.end());
}

void append_error(Bytes& out, const Error& error)
{
	const std::string_view text = std::string_view(error.text).substr(0, MAX_ERROR_TEXT);

	append(out, static_cast<std::uint16_t>(error.code));
	out.push_back(static_cast<std::uint8_t>(text.size()));
	out.insert(out.end(), text.begin(), text.end());
}

Err append_payload(Bytes& out, const Body& body)
{
	switch (type_of(body))
	{
	case Type::heartbeat:
	case Type::pong:
	case Type::udp_register:
	case Type::udp_register_ack:
		break;
	case Type::tun_config:
		return vpn::encode(std::get<TunConfig>(body), out);
	case Type::rekey:
		append_key(out, std::get<Rekey>(body).new_key_id, std::get<Rekey>(body).eph_pub);
		break;
	case Type::rekey_ack:
		append_key(out, std::get<RekeyAck>(body).new_key_id, std::get<RekeyAck>(body).eph_pub);
		break;
	case Type::udp_probe:
		append(out, std::get<UdpProbe>(body).nonce);
		break;
	case Type::udp_probe_pong:
		append(out, std::get<UdpProbePong>(body).nonce);
		break;
	case Type::fallback_notice:
		append(out, std::get<FallbackNotice>(body).reason);
		break;
	case Type::error:
		append_error(out, std::get<Error>(body));
		break;
	case Type::close:
		append(out, static_cast<std::uint16_t>(std::get<Close>(body).reason));
		break;
	}
	return Err::ok;
}

template <class KeyMessage>
std::optional<Body> parse_key(View in)
{
	if (KEY_PAYLOAD_SIZE != in.size())
	{
		return std::nullopt;
	}
	KeyMessage body{ in[0], {} };

	std::ranges::copy(in.subspan(1), body.eph_pub.begin());
	return body;
}

std::optional<Body> parse_error(View in)
{
	if (ERROR_PREFIX_SIZE > in.size() || ERROR_PREFIX_SIZE + in[2] != in.size())
	{
		return std::nullopt;
	}
	const View text = in.subspan(ERROR_PREFIX_SIZE);

	return Error{ Code{ bytes::get<std::uint16_t>(in.data()) }, { text.begin(), text.end() } };
}

std::optional<Body> parse_tun_config(View in)
{
	TunConfig config;

	if (Err::ok != vpn::decode(in, config))
	{
		return std::nullopt;
	}
	return config;
}

/** Parses a payload. Gives nothing for an unknown type, a wrong size or bad contents. */
std::optional<Body> parse_payload(Type type, View in)
{
	const auto when = [](bool size_is_right, auto make) -> std::optional<Body>
	{ return size_is_right ? std::optional<Body>(make()) : std::nullopt; };
	const auto u16 = [in] { return bytes::get<std::uint16_t>(in.data()); };
	const auto u64 = [in] { return bytes::get<std::uint64_t>(in.data()); };

	switch (type)
	{
	case Type::heartbeat:
		return when(in.empty(), [] { return Heartbeat{}; });
	case Type::pong:
		return when(in.empty(), [] { return Pong{}; });
	case Type::tun_config:
		return parse_tun_config(in);
	case Type::rekey:
		return parse_key<Rekey>(in);
	case Type::rekey_ack:
		return parse_key<RekeyAck>(in);
	case Type::udp_register:
		return when(in.empty(), [] { return UdpRegister{}; });
	case Type::udp_register_ack:
		return when(in.empty(), [] { return UdpRegisterAck{}; });
	case Type::udp_probe:
		return when(8 == in.size(), [&] { return UdpProbe{ u64() }; });
	case Type::udp_probe_pong:
		return when(8 == in.size(), [&] { return UdpProbePong{ u64() }; });
	case Type::fallback_notice:
		return when(2 == in.size(), [&] { return FallbackNotice{ u16() }; });
	case Type::error:
		return parse_error(in);
	case Type::close:
		return when(2 == in.size(), [&] { return Close{ Code{ u16() } }; });
	}
	return std::nullopt;
}

} // namespace

Type type_of(const Body& body) noexcept
{
	return TYPES[body.index()];
}

Err encode(const Message& message, Bytes& out)
{
	out.assign(HEADER_SIZE, 0);
	const Err err = append_payload(out, message.body);

	if (Err::ok != err)
	{
		out.clear();
		return err;
	}
	out[0] = static_cast<std::uint8_t>(type_of(message.body));
	bytes::put(&out[1], message.request_id);
	bytes::put(&out[5], static_cast<std::uint16_t>(out.size() - HEADER_SIZE));
	return Err::ok;
}

Err decode(View in, Message& out)
{
	if (HEADER_SIZE > in.size() ||
	    HEADER_SIZE + bytes::get<std::uint16_t>(&in[5]) != in.size())
	{
		return Err::protocol;
	}
	std::optional<Body> body = parse_payload(Type{ in[0] }, in.subspan(HEADER_SIZE));

	if (!body)
	{
		return Err::protocol;
	}
	out.request_id = bytes::get<std::uint32_t>(&in[1]);
	out.body = *std::move(body);
	return Err::ok;
}

const char* to_string(Type type) noexcept
{
	switch (type)
	{
	case Type::heartbeat:
		return "HEARTBEAT";
	case Type::pong:
		return "PONG";
	case Type::tun_config:
		return "TUN_CONFIG";
	case Type::rekey:
		return "REKEY";
	case Type::rekey_ack:
		return "REKEY_ACK";
	case Type::udp_register:
		return "UDP_REGISTER";
	case Type::udp_register_ack:
		return "UDP_REGISTER_ACK";
	case Type::udp_probe:
		return "UDP_PROBE";
	case Type::udp_probe_pong:
		return "UDP_PROBE_PONG";
	case Type::fallback_notice:
		return "FALLBACK_NOTICE";
	case Type::error:
		return "ERROR";
	case Type::close:
		return "CLOSE";
	}
	return "UNKNOWN";
}

const char* to_string(Code code) noexcept
{
	switch (code)
	{
	case Code::normal:
		return "NORMAL";
	case Code::auth_failed:
		return "AUTH_FAILED";
	case Code::no_address:
		return "NO_ADDRESS";
	case Code::protocol_error:
		return "PROTOCOL_ERROR";
	case Code::udp_unavailable:
		return "UDP_UNAVAILABLE";
	case Code::rekey_failed:
		return "REKEY_FAILED";
	case Code::shutdown:
		return "SHUTDOWN";
	case Code::timeout:
		return "TIMEOUT";
	case Code::server_busy:
		return "SERVER_BUSY";
	case Code::internal:
		return "INTERNAL";
	case Code::revoked:
		return "REVOKED";
	}
	return "UNKNOWN";
}

} // namespace vpn::ctrl
