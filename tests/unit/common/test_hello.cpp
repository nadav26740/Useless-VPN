#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/hello.hpp"

#include <algorithm>
#include <random>
#include <set>

using namespace vpn;
using Bytes = std::vector<std::uint8_t>;

namespace
{

// The fields of 02-protocol.md §4.6, written by hand.
const std::string VERSION = "00010005302e392e36";
const std::string FEATURES = "000200080000000000000000";
const std::string CIPHER = "0003000101";
const std::string METHOD = "0004000101";
const std::string MAX_BODY = "000500021000";
const std::string SESSION = "00100004abcdef17";
const std::string IP4 = "001100050a08001718";
const std::string MTU = "001200020578";
const std::string IP6 = "00130011fd00000800000000000000000000001740";
const std::string DNS = "001400080909090009090901";

const std::string HELLO = VERSION + FEATURES + CIPHER + METHOD + MAX_BODY;
const std::string WELCOME =
    VERSION + FEATURES + CIPHER + METHOD + MAX_BODY + SESSION + IP4 + MTU + IP6 + DNS;

Welcome sample_welcome()
{
	Welcome welcome;

	welcome.software_version = "0.9.6";
	welcome.tunnel.tun_ip = { 10, 8, 0, 23 };
	welcome.tunnel.session_id = 0xABCDEF17;
	welcome.tunnel.tun_ip6 = { { 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17 }, 64 };
	welcome.tunnel.dns = { { 9, 9, 9, 0 }, { 9, 9, 9, 1 } };
	return welcome;
}

template <class Message>
Err decode_bytes(const Bytes& wire, Message& out, std::uint16_t& field)
{
	const Bytes exact(wire.begin(), wire.end()); // heap block of the exact size, for ASan

	return decode(exact, out, field);
}

template <class Message>
Err decode_hex(const std::string& hex)
{
	Message out;
	std::uint16_t field = 0;

	return decode_bytes(test::from_hex(hex), out, field);
}

std::string without(std::string text, const std::string& part)
{
	return text.erase(text.find(part), part.size());
}

std::string replaced(const std::string& text, const std::string& part, const std::string& by)
{
	return without(text, part) + by;
}

} // namespace

TEST(hello_matches_the_wire_format)
{
	Bytes wire;
	Hello back;
	std::uint16_t field = 0;

	ASSERT_EQ(Err::ok, encode(own_hello("0.9.6"), wire));
	ASSERT_BYTES_EQ(test::from_hex(HELLO), wire);
	ASSERT_EQ(Err::ok, decode_bytes(wire, back, field));
	ASSERT_EQ(std::string("0.9.6"), back.software_version);
	ASSERT_EQ(0U, back.features);
	ASSERT_TRUE(std::vector{ UdpCipher::aes_256_gcm } == back.udp_ciphers);
	ASSERT_TRUE(std::vector{ RekeyMethod::x25519 } == back.rekey_methods);
	ASSERT_EQ(4096, back.max_frame_body);
	ASSERT_TRUE(!back.reserved);
}

TEST(welcome_matches_the_wire_format)
{
	const Welcome welcome = sample_welcome();
	Bytes wire;
	Welcome back;
	std::uint16_t field = 0;

	ASSERT_EQ(Err::ok, encode(welcome, wire));
	ASSERT_BYTES_EQ(test::from_hex(WELCOME), wire);
	ASSERT_EQ(Err::ok, decode_bytes(wire, back, field));
	ASSERT_EQ(std::string("0.9.6"), back.software_version);
	ASSERT_TRUE(UdpCipher::aes_256_gcm == back.udp_cipher);
	ASSERT_TRUE(RekeyMethod::x25519 == back.rekey_method);
	ASSERT_TRUE(welcome.tunnel == back.tunnel);
}

TEST(optional_fields_can_be_missing)
{
	Hello hello;
	Welcome welcome;
	std::uint16_t field = 0;

	ASSERT_EQ(Err::ok, decode(test::from_hex(FEATURES + CIPHER + METHOD), hello, field));
	ASSERT_TRUE(hello.software_version.empty());
	ASSERT_EQ(4096, hello.max_frame_body);
	ASSERT_EQ(Err::ok, decode(test::from_hex(FEATURES + CIPHER + METHOD + SESSION + IP4 + MTU),
	                          welcome, field));
	ASSERT_TRUE(welcome.software_version.empty());
	ASSERT_EQ(4096, welcome.max_frame_body);
	ASSERT_TRUE(!welcome.tunnel.tun_ip6);
	ASSERT_TRUE(welcome.tunnel.dns.empty());
}

TEST(required_fields_must_be_there_once)
{
	for (const std::string& part : { FEATURES, CIPHER, METHOD })
	{
		ASSERT_EQ(Err::protocol, decode_hex<Hello>(without(HELLO, part)));
	}
	for (const std::string& part : { FEATURES, CIPHER, METHOD, SESSION, IP4, MTU })
	{
		ASSERT_EQ(Err::protocol, decode_hex<Welcome>(without(WELCOME, part)));
	}
	for (const std::string& part : { VERSION, FEATURES, CIPHER, METHOD, MAX_BODY })
	{
		ASSERT_EQ(Err::protocol, decode_hex<Hello>(HELLO + part));
	}
	ASSERT_EQ(Err::protocol, decode_hex<Welcome>(WELCOME + DNS));
	ASSERT_EQ(Err::protocol, decode_hex<Hello>(HELLO + "0100000001000000")); // unknown, twice
	ASSERT_EQ(Err::protocol, decode_hex<Hello>(HELLO + "0100000081000000")); // the critical bit
	ASSERT_EQ(Err::protocol, decode_hex<Hello>(""));
}

TEST(fields_come_in_any_order)
{
	ASSERT_EQ(Err::ok, decode_hex<Hello>(MAX_BODY + METHOD + CIPHER + FEATURES + VERSION));
	ASSERT_EQ(Err::ok, decode_hex<Welcome>(DNS + IP6 + MTU + IP4 + SESSION + METHOD + CIPHER +
	                                       FEATURES));
}

TEST(unknown_fields_are_ignored_unless_critical)
{
	Hello hello = own_hello("kept");
	std::uint16_t field = 0;

	ASSERT_EQ(Err::ok, decode_hex<Hello>("01230003aabbcc" + HELLO + "7a5500007fff0000"));
	ASSERT_EQ(Err::ok, decode_hex<Hello>(HELLO + SESSION)); // WELCOME's field in HELLO
	ASSERT_EQ(Err::unsupported,
	          decode(test::from_hex("81230003aabbcc" + HELLO + "81240000"), hello, field));
	ASSERT_EQ(0x0123, field); // the first one
	ASSERT_EQ(std::string("kept"), hello.software_version);
	// Known fields may have the critical bit.
	ASSERT_EQ(Err::ok, decode_hex<Hello>(replaced(HELLO, CIPHER, "8003000101")));
	// A broken payload is a protocol error even with an unknown critical field in front.
	ASSERT_EQ(Err::protocol, decode_hex<Hello>("81230000" + HELLO + "0001"));
	ASSERT_EQ(Err::protocol, decode_hex<Hello>("00000000" + HELLO)); // number 0
	ASSERT_EQ(Err::protocol, decode_hex<Hello>("80000000" + HELLO));
}

TEST(wrong_values_are_rejected)
{
	const auto hello = [](const std::string& part, const std::string& by)
	{ return Err::protocol == decode_hex<Hello>(replaced(HELLO, part, by)); };
	const auto welcome = [](const std::string& part, const std::string& by)
	{ return Err::protocol == decode_hex<Welcome>(replaced(WELCOME, part, by)); };

	ASSERT_TRUE(hello(VERSION, "00010000"));
	ASSERT_TRUE(hello(VERSION, "000100030a0b0c"));         // control characters
	ASSERT_TRUE(hello(VERSION, "00010021" + std::string(66, '3'))); // 33 characters
	ASSERT_TRUE(!hello(VERSION, "00010020" + std::string(64, '3')));
	ASSERT_TRUE(hello(FEATURES, "0002000400000000"));
	ASSERT_TRUE(hello(CIPHER, "00030000"));
	ASSERT_TRUE(hello(CIPHER, "00030021" + std::string(66, '1'))); // 33 entries
	ASSERT_TRUE(!hello(CIPHER, "00030020" + std::string(64, '1')));
	ASSERT_TRUE(hello(METHOD, "00040000"));
	ASSERT_TRUE(hello(MAX_BODY, "000500020fff"));
	ASSERT_TRUE(hello(MAX_BODY, "0005000110"));
	ASSERT_TRUE(!hello(MAX_BODY, "00050002ffff"));

	ASSERT_TRUE(welcome(CIPHER, "000300020101")); // a list
	ASSERT_TRUE(welcome(SESSION, "00100003abcdef"));
	ASSERT_TRUE(welcome(IP4, "001100040a080017"));
	ASSERT_TRUE(welcome(IP4, "001100050a08001710")); // prefix 16
	ASSERT_TRUE(welcome(MTU, "00120002023f"));       // 575
	ASSERT_TRUE(welcome(MTU, "0012000205dd"));       // 1501
	ASSERT_TRUE(welcome(IP6, "00130010" + std::string(32, '0')));
	ASSERT_TRUE(welcome(IP6, "00130011" + std::string(34, '0'))); // prefix 0
	ASSERT_TRUE(welcome(DNS, "00140000"));
	ASSERT_TRUE(welcome(DNS, "00140003090909"));
	ASSERT_TRUE(welcome(DNS, "00140010" + std::string(32, '9'))); // 4 servers
}

TEST(every_cut_is_rejected)
{
	const Bytes hello = test::from_hex(HELLO);
	const Bytes welcome = test::from_hex(WELCOME);
	Hello hello_out;
	Welcome welcome_out;
	std::uint16_t field = 0;

	for (std::size_t size = 0; hello.size() > size; ++size)
	{
		// Without the last field, which is optional, the rest is a whole payload.
		const Err expected = (hello.size() - 6 == size) ? Err::ok : Err::protocol;

		ASSERT_EQ(expected, decode(std::span(hello).first(size), hello_out, field));
	}
	for (std::size_t size = 0; welcome.size() > size; ++size)
	{
		const std::size_t missing = welcome.size() - size; // DNS is 12 bytes, IPv6 21
		const Err expected = (12 == missing || 33 == missing) ? Err::ok : Err::protocol;

		ASSERT_EQ(expected, decode(std::span(welcome).first(size), welcome_out, field));
	}
}

TEST(values_out_of_range_are_not_encoded)
{
	const auto refuses = [](auto message, auto change)
	{
		Bytes out{ 1, 2, 3 };

		change(message);
		return Err::invalid == encode(message, out) && Bytes{ 1, 2, 3 } == out;
	};
	const Hello hello = own_hello("0.9.6");

	ASSERT_TRUE(refuses(hello, [](Hello& m) { m.software_version = "a b"; }));
	ASSERT_TRUE(refuses(hello, [](Hello& m) { m.udp_ciphers.clear(); }));
	ASSERT_TRUE(refuses(hello, [](Hello& m) { m.rekey_methods.resize(33); }));
	ASSERT_TRUE(refuses(hello, [](Hello& m) { m.max_frame_body = 4095; }));
	ASSERT_TRUE(refuses(hello, [](Hello& m) { m.reserved = { 0x0001, {} }; }));
	ASSERT_TRUE(refuses(hello, [](Hello& m) { m.reserved = { 0x7A00, Bytes(17) }; }));
	ASSERT_TRUE(refuses(sample_welcome(), [](Welcome& m) { m.tunnel.mtu = 1501; }));
	ASSERT_TRUE(refuses(sample_welcome(), [](Welcome& m) { m.reserved = { 0x7B00, {} }; }));
}

TEST(reserved_values_are_random_and_ignored)
{
	std::set<std::uint16_t> numbers;
	std::set<std::size_t> positions;

	for (int round = 0; 200 > round; ++round)
	{
		Hello hello = own_hello("0.9.6");
		Welcome welcome = sample_welcome();
		Welcome chosen;
		Bytes wire;
		Hello back;
		Welcome welcome_back;
		std::uint16_t field = 0;

		ASSERT_EQ(Err::ok, add_reserved(hello));
		ASSERT_EQ(2U, hello.udp_ciphers.size());
		ASSERT_EQ(2U, hello.rekey_methods.size());
		ASSERT_EQ(Err::ok, encode(hello, wire));
		ASSERT_EQ(Err::ok, decode_bytes(wire, back, field));
		ASSERT_TRUE(!back.reserved);
		ASSERT_TRUE(hello.udp_ciphers == back.udp_ciphers);
		ASSERT_EQ(Err::ok, choose(back, chosen));
		ASSERT_TRUE(UdpCipher::aes_256_gcm == chosen.udp_cipher);
		ASSERT_TRUE(RekeyMethod::x25519 == chosen.rekey_method);
		numbers.insert(hello.reserved->number);
		positions.insert(
		    static_cast<std::size_t>(std::ranges::find(hello.udp_ciphers, UdpCipher::aes_256_gcm) -
		                             hello.udp_ciphers.begin()));

		wire.clear();
		ASSERT_EQ(Err::ok, add_reserved(welcome));
		ASSERT_EQ(Err::ok, encode(welcome, wire));
		ASSERT_EQ(Err::ok, decode_bytes(wire, welcome_back, field));
		ASSERT_TRUE(welcome.tunnel == welcome_back.tunnel);
	}
	ASSERT_TRUE(50 < numbers.size());
	ASSERT_EQ(2U, positions.size()); // before and after the real entry
}

TEST(the_server_chooses_only_what_both_have)
{
	Hello offer = own_hello("9.9.9");
	Welcome welcome;

	// A future client: more features, better ciphers and methods first.
	offer.features = ~std::uint64_t{ 0 };
	offer.udp_ciphers = { UdpCipher{ 7 }, UdpCipher::aes_256_gcm };
	offer.rekey_methods = { RekeyMethod{ 2 }, RekeyMethod::x25519 };
	ASSERT_EQ(Err::ok, choose(offer, welcome));
	ASSERT_EQ(0U, welcome.features);
	ASSERT_TRUE(UdpCipher::aes_256_gcm == welcome.udp_cipher);
	ASSERT_TRUE(RekeyMethod::x25519 == welcome.rekey_method);
	ASSERT_TRUE(is_answer(welcome, offer));

	offer.udp_ciphers = { UdpCipher{ 7 } };
	ASSERT_EQ(Err::unsupported, choose(offer, welcome));
	offer = own_hello("9.9.9");
	offer.rekey_methods = { RekeyMethod{ 2 } };
	ASSERT_EQ(Err::unsupported, choose(offer, welcome));
}

TEST(the_client_accepts_only_what_it_offered)
{
	Hello offer = own_hello("0.9.6");
	const Welcome good = sample_welcome();
	const auto accepts = [&offer, &good](auto change)
	{
		Welcome welcome = good;

		change(welcome);
		return is_answer(welcome, offer);
	};

	offer.udp_ciphers.push_back(UdpCipher{ 0xF3 });
	offer.rekey_methods.push_back(RekeyMethod{ 0xF3 });
	ASSERT_TRUE(is_answer(good, offer));
	ASSERT_TRUE(!accepts([](Welcome& m) { m.features = 1; }));
	ASSERT_TRUE(!accepts([](Welcome& m) { m.udp_cipher = UdpCipher{ 2 }; }));
	ASSERT_TRUE(!accepts([](Welcome& m) { m.rekey_method = RekeyMethod{ 2 }; }));
	ASSERT_TRUE(!accepts([](Welcome& m) { m.udp_cipher = UdpCipher{ 0xF3 }; }));
	ASSERT_TRUE(!accepts([](Welcome& m) { m.rekey_method = RekeyMethod{ 0xF3 }; }));
}

TEST(random_input_never_reads_out_of_bounds)
{
	std::mt19937 random(1);
	const Bytes hello = test::from_hex(HELLO);
	const Bytes welcome = test::from_hex(WELCOME);

	for (int round = 0; 20000 > round; ++round)
	{
		Bytes wire = (0 == round % 2) ? hello : welcome;
		Hello hello_out;
		Welcome welcome_out;
		std::uint16_t field = 0;

		for (unsigned change = 1 + random() % 4; 0 < change; --change)
		{
			wire[random() % wire.size()] = static_cast<std::uint8_t>(random());
		}
		wire.resize(wire.size() - random() % 3);
		(void)decode_bytes(wire, hello_out, field);
		(void)decode_bytes(wire, welcome_out, field);
	}
}
