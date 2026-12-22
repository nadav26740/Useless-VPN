#include "vpn/hello.hpp"

#include "vpn/bytes.hpp"
#include "vpn/crypto.hpp"

#include <algorithm>
#include <array>
#include <bitset>
#include <concepts>
#include <iterator>
#include <utility>

namespace vpn
{

namespace
{

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;

/** Field numbers. HELLO and WELCOME share them. */
enum class Field : std::uint16_t
{
	software_version = 0x0001,
	features = 0x0002,
	udp_ciphers = 0x0003,   // WELCOME: the chosen one
	rekey_methods = 0x0004, // WELCOME: the chosen one
	max_frame_body = 0x0005,
	session_id = 0x0010,
	tun_ip4 = 0x0011,
	mtu = 0x0012,
	tun_ip6 = 0x0013,
	dns4 = 0x0014
};

constexpr std::uint16_t CRITICAL = 0x8000;
constexpr std::size_t FIELD_HEADER = 4;
constexpr std::size_t IP4_SIZE = 4;
constexpr std::size_t IP6_SIZE = 16;
constexpr std::size_t MAX_VERSION_TEXT = 32;

constexpr std::uint64_t OWN_FEATURES = 0; // none is defined yet
constexpr std::array OWN_CIPHERS{ UdpCipher::aes_256_gcm };
constexpr std::array OWN_REKEY_METHODS{ RekeyMethod::x25519 };

constexpr std::array HELLO_FIELDS{ Field::software_version, Field::features, Field::udp_ciphers,
	                               Field::rekey_methods, Field::max_frame_body };
constexpr std::array WELCOME_FIELDS{ Field::software_version, Field::features,
	                                 Field::udp_ciphers,      Field::rekey_methods,
	                                 Field::max_frame_body,   Field::session_id,
	                                 Field::tun_ip4,          Field::mtu,
	                                 Field::tun_ip6,          Field::dns4 };

template <class T>
bool contains(std::span<const T> values, T wanted) noexcept
{
	return values.end() != std::ranges::find(values, wanted);
}

void append_field(Bytes& out, std::uint16_t number, View value)
{
	std::array<std::uint8_t, FIELD_HEADER> header{};

	bytes::put(header.data(), number);
	bytes::put(&header[2], static_cast<std::uint16_t>(value.size()));
	out.insert(out.end(), header.begin(), header.end());
	out.insert(out.end(), value.begin(), value.end());
}

void append_field(Bytes& out, Field field, View value)
{
	append_field(out, static_cast<std::uint16_t>(field), value);
}

template <std::unsigned_integral T>
void append_number(Bytes& out, Field field, T value)
{
	std::array<std::uint8_t, sizeof(T)> raw{};

	bytes::put(raw.data(), value);
	append_field(out, field, raw);
}

template <class Entry>
void append_list(Bytes& out, Field field, std::span<const Entry> entries)
{
	Bytes raw;

	std::ranges::transform(entries, std::back_inserter(raw),
	                       [](Entry entry) { return static_cast<std::uint8_t>(entry); });
	append_field(out, field, raw);
}

void append_version(Bytes& out, const std::string& version)
{
	if (!version.empty())
	{
		append_field(out, Field::software_version, Bytes(version.begin(), version.end()));
	}
}

bool is_reserved_field(std::uint16_t number) noexcept
{
	return proto::RESERVED_FIELD_FIRST <= number && proto::RESERVED_FIELD_LAST >= number;
}

/** The ranges that HELLO and WELCOME share. */
template <class Message>
bool common_values_valid(const Message& message) noexcept
{
	return (message.software_version.empty() || is_software_version(message.software_version)) &&
	       proto::MAX_FRAME_BODY <= message.max_frame_body &&
	       (!message.reserved || (is_reserved_field(message.reserved->number) &&
	                              ReservedField::MAX_SIZE >= message.reserved->value.size()));
}

template <class Entry>
bool list_size_valid(const std::vector<Entry>& list) noexcept
{
	return !list.empty() && Hello::MAX_LIST >= list.size();
}

/** A payload cut into its fields. The views point into the payload. */
class Fields
{
public:
	/**
	 * @brief Checks the structure first, then unknown critical fields.
	 * @param known The fields to keep.
	 * @return As decode() in the header.
	 */
	Err parse(View in, std::span<const Field> known, std::uint16_t& unsupported)
	{
		std::bitset<CRITICAL> seen;
		std::uint16_t unknown_critical = 0;

		while (!in.empty())
		{
			if (FIELD_HEADER > in.size())
			{
				return Err::protocol;
			}
			const auto id = bytes::get<std::uint16_t>(in.data());
			const std::size_t length = bytes::get<std::uint16_t>(&in[2]);
			const auto number = static_cast<std::uint16_t>(id & ~CRITICAL);

			in = in.subspan(FIELD_HEADER);
			if (0 == number || seen[number] || length > in.size())
			{
				return Err::protocol;
			}
			seen.set(number);
			if (contains(known, Field{ number }))
			{
				fields_.emplace_back(Field{ number }, in.first(length));
			}
			else if (id != number && 0 == unknown_critical)
			{
				unknown_critical = number;
			}
			in = in.subspan(length);
		}
		if (0 != unknown_critical)
		{
			unsupported = unknown_critical;
			return Err::unsupported;
		}
		return Err::ok;
	}

	/** @return The value of a field, or nullopt when the payload doesn't have it. */
	[[nodiscard]] std::optional<View> find(Field field) const noexcept
	{
		const auto found = std::ranges::find(fields_, field, &std::pair<Field, View>::first);

		return (fields_.end() == found) ? std::nullopt : std::optional<View>(found->second);
	}

	/** @brief Reads a required field of a fixed size. @return False when it's missing or wrong. */
	template <std::unsigned_integral T>
	[[nodiscard]] bool number(Field field, T& out) const noexcept
	{
		const std::optional<View> value = find(field);

		if (!value || sizeof(T) != value->size())
		{
			return false;
		}
		out = bytes::get<T>(value->data());
		return true;
	}

	/** @brief Reads the fields that HELLO and WELCOME share. @return False when one is wrong. */
	template <class Message>
	[[nodiscard]] bool common(Message& out) const
	{
		if (const std::optional<View> version = find(Field::software_version))
		{
			out.software_version.assign(version->begin(), version->end());
			if (!is_software_version(out.software_version))
			{
				return false;
			}
		}
		return number(Field::features, out.features) &&
		       (!find(Field::max_frame_body) ||
		        number(Field::max_frame_body, out.max_frame_body)) &&
		       common_values_valid(out);
	}

	/** @brief Reads a required list. @return False when it's missing, empty or too long. */
	template <class Entry>
	[[nodiscard]] bool list(Field field, std::vector<Entry>& out) const
	{
		const std::optional<View> value = find(field);

		if (!value)
		{
			return false;
		}
		std::ranges::transform(*value, std::back_inserter(out),
		                       [](std::uint8_t entry) { return Entry{ entry }; });
		return list_size_valid(out);
	}

private:
	std::vector<std::pair<Field, View>> fields_;
};

/** @brief Reads the tunnel settings of WELCOME. @return False when one is missing or wrong. */
bool read_tunnel(const Fields& fields, TunConfig& out)
{
	const std::optional<View> ip4 = fields.find(Field::tun_ip4);
	const std::optional<View> ip6 = fields.find(Field::tun_ip6);
	const std::optional<View> dns = fields.find(Field::dns4);

	if (!fields.number(Field::session_id, out.session_id) ||
	    !fields.number(Field::mtu, out.mtu) || !ip4 || IP4_SIZE + 1 != ip4->size() ||
	    (ip6 && IP6_SIZE + 1 != ip6->size()) ||
	    (dns && (dns->empty() || 0 != dns->size() % IP4_SIZE)))
	{
		return false;
	}
	std::ranges::copy(ip4->first(IP4_SIZE), out.tun_ip.begin());
	out.prefix_len = (*ip4)[IP4_SIZE];
	if (ip6)
	{
		TunIp6& address = out.tun_ip6.emplace();

		std::ranges::copy(ip6->first(IP6_SIZE), address.ip.begin());
		address.prefix_len = (*ip6)[IP6_SIZE];
	}
	for (View rest = dns.value_or(View{}); !rest.empty(); rest = rest.subspan(IP4_SIZE))
	{
		std::ranges::copy(rest.first(IP4_SIZE), out.dns.emplace_back().begin());
	}
	return is_valid(out);
}

/** @brief The first entry of the peer's list that is also in the own one, or nullopt. */
template <class Entry>
std::optional<Entry> first_common(std::span<const Entry> offered,
                                  std::span<const Entry> own) noexcept
{
	const auto found = std::ranges::find_if(
	    offered, [own](Entry entry) { return contains(own, entry); });

	return (offered.end() == found) ? std::nullopt : std::optional<Entry>(*found);
}

Err random_reserved(std::optional<ReservedField>& out)
{
	std::array<std::uint8_t, 2 + ReservedField::MAX_SIZE> random{};

	if (Err::ok != crypto::random_bytes(random))
	{
		return Err::crypto;
	}
	const auto value = View(random).subspan(2).first(random[1] % (ReservedField::MAX_SIZE + 1));

	out = ReservedField{ static_cast<std::uint16_t>(proto::RESERVED_FIELD_FIRST + random[0]),
		                 { value.begin(), value.end() } };
	return Err::ok;
}

/** @brief Puts a random reserved entry at a random position. */
template <class Entry>
Err insert_reserved(std::vector<Entry>& list)
{
	std::array<std::uint8_t, 2> random{};

	if (Err::ok != crypto::random_bytes(random))
	{
		return Err::crypto;
	}
	const auto position = static_cast<std::ptrdiff_t>(random[1] % (list.size() + 1));

	const auto entry = static_cast<std::uint8_t>(proto::RESERVED_ENTRY_FIRST | (random[0] & 0x0FU));

	// A number that no enumerator has is the point here.
	// NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
	list.insert(list.begin() + position, Entry{ entry });
	return Err::ok;
}

} // namespace

bool is_software_version(std::string_view text) noexcept
{
	return !text.empty() && MAX_VERSION_TEXT >= text.size() &&
	       std::ranges::all_of(text,
	                           [](char c)
	                           {
		                           return ('0' <= c && '9' >= c) || ('A' <= c && 'Z' >= c) ||
		                                  ('a' <= c && 'z' >= c) || '.' == c || '+' == c ||
		                                  '-' == c;
	                           });
}

Hello own_hello(std::string_view software_version)
{
	Hello hello;

	hello.software_version = software_version;
	hello.features = OWN_FEATURES;
	hello.udp_ciphers.assign(OWN_CIPHERS.begin(), OWN_CIPHERS.end());
	hello.rekey_methods.assign(OWN_REKEY_METHODS.begin(), OWN_REKEY_METHODS.end());
	return hello;
}

Err add_reserved(Hello& hello)
{
	if (Err::ok != random_reserved(hello.reserved) ||
	    Err::ok != insert_reserved(hello.udp_ciphers) ||
	    Err::ok != insert_reserved(hello.rekey_methods))
	{
		return Err::crypto;
	}
	return Err::ok;
}

Err add_reserved(Welcome& welcome)
{
	return random_reserved(welcome.reserved);
}

Err choose(const Hello& offer, Welcome& out) noexcept
{
	const auto cipher = first_common<UdpCipher>(offer.udp_ciphers, OWN_CIPHERS);
	const auto method = first_common<RekeyMethod>(offer.rekey_methods, OWN_REKEY_METHODS);

	if (!cipher || !method)
	{
		return Err::unsupported;
	}
	out.features = offer.features & OWN_FEATURES;
	out.udp_cipher = *cipher;
	out.rekey_method = *method;
	return Err::ok;
}

bool is_answer(const Welcome& welcome, const Hello& offer) noexcept
{
	// Reserved entries are offered too, but nobody may choose them.
	return 0 == (welcome.features & ~offer.features) &&
	       proto::RESERVED_ENTRY_FIRST > static_cast<std::uint8_t>(welcome.udp_cipher) &&
	       proto::RESERVED_ENTRY_FIRST > static_cast<std::uint8_t>(welcome.rekey_method) &&
	       contains<UdpCipher>(offer.udp_ciphers, welcome.udp_cipher) &&
	       contains<RekeyMethod>(offer.rekey_methods, welcome.rekey_method);
}

Err encode(const Hello& hello, Bytes& out)
{
	if (!common_values_valid(hello) || !list_size_valid(hello.udp_ciphers) ||
	    !list_size_valid(hello.rekey_methods))
	{
		return Err::invalid;
	}
	append_version(out, hello.software_version);
	append_number(out, Field::features, hello.features);
	append_list<UdpCipher>(out, Field::udp_ciphers, hello.udp_ciphers);
	append_list<RekeyMethod>(out, Field::rekey_methods, hello.rekey_methods);
	append_number(out, Field::max_frame_body, hello.max_frame_body);
	if (hello.reserved)
	{
		append_field(out, hello.reserved->number, hello.reserved->value);
	}
	return Err::ok;
}

Err encode(const Welcome& welcome, Bytes& out)
{
	const TunConfig& tunnel = welcome.tunnel;

	if (!common_values_valid(welcome) || !is_valid(tunnel))
	{
		return Err::invalid;
	}
	Bytes ip4(tunnel.tun_ip.begin(), tunnel.tun_ip.end());

	ip4.push_back(tunnel.prefix_len);
	append_version(out, welcome.software_version);
	append_number(out, Field::features, welcome.features);
	append_number(out, Field::udp_ciphers, static_cast<std::uint8_t>(welcome.udp_cipher));
	append_number(out, Field::rekey_methods, static_cast<std::uint8_t>(welcome.rekey_method));
	append_number(out, Field::max_frame_body, welcome.max_frame_body);
	append_number(out, Field::session_id, tunnel.session_id);
	append_field(out, Field::tun_ip4, ip4);
	append_number(out, Field::mtu, tunnel.mtu);
	if (tunnel.tun_ip6)
	{
		Bytes ip6(tunnel.tun_ip6->ip.begin(), tunnel.tun_ip6->ip.end());

		ip6.push_back(tunnel.tun_ip6->prefix_len);
		append_field(out, Field::tun_ip6, ip6);
	}
	if (!tunnel.dns.empty())
	{
		Bytes dns;

		for (const TunConfig::Ip4& server : tunnel.dns)
		{
			dns.insert(dns.end(), server.begin(), server.end());
		}
		append_field(out, Field::dns4, dns);
	}
	if (welcome.reserved)
	{
		append_field(out, welcome.reserved->number, welcome.reserved->value);
	}
	return Err::ok;
}

Err decode(View in, Hello& out, std::uint16_t& unsupported)
{
	Fields fields;
	Hello hello;

	if (const Err err = fields.parse(in, HELLO_FIELDS, unsupported); Err::ok != err)
	{
		return err;
	}
	if (!fields.common(hello) || !fields.list(Field::udp_ciphers, hello.udp_ciphers) ||
	    !fields.list(Field::rekey_methods, hello.rekey_methods))
	{
		return Err::protocol;
	}
	out = std::move(hello);
	return Err::ok;
}

Err decode(View in, Welcome& out, std::uint16_t& unsupported)
{
	Fields fields;
	Welcome welcome;
	std::uint8_t cipher = 0;
	std::uint8_t method = 0;

	if (const Err err = fields.parse(in, WELCOME_FIELDS, unsupported); Err::ok != err)
	{
		return err;
	}
	if (!fields.common(welcome) || !fields.number(Field::udp_ciphers, cipher) ||
	    !fields.number(Field::rekey_methods, method) || !read_tunnel(fields, welcome.tunnel))
	{
		return Err::protocol;
	}
	welcome.udp_cipher = UdpCipher{ cipher };
	welcome.rekey_method = RekeyMethod{ method };
	out = std::move(welcome);
	return Err::ok;
}

} // namespace vpn
