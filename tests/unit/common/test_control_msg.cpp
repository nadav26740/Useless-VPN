#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/control_msg.hpp"

#include <random>

using namespace vpn;
using Bytes = std::vector<std::uint8_t>;

namespace
{

ctrl::PublicKey sample_key()
{
	ctrl::PublicKey key{};

	for (std::size_t i = 0; key.size() > i; ++i)
	{
		key[i] = static_cast<std::uint8_t>(i);
	}
	return key;
}

TunConfig sample_config(bool with_ip6, std::size_t dns_count)
{
	TunConfig config;

	config.tun_ip = { 10, 8, 0, 23 };
	config.session_id = 0xABCDEF17;
	if (with_ip6)
	{
		config.tun_ip6 = { { 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17 }, 64 };
	}
	for (std::size_t i = 0; dns_count > i; ++i)
	{
		config.dns.push_back({ 9, 9, 9, static_cast<std::uint8_t>(i) });
	}
	return config;
}

struct Sample
{
	ctrl::Type type;
	ctrl::Message message;
	std::string wire; // hex
};

/** Every message type with its exact wire form. */
std::vector<Sample> samples()
{
	const std::string key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

	return {
		{ ctrl::Type::heartbeat, { 1, ctrl::Heartbeat{} }, "01000000010000" },
		{ ctrl::Type::pong, { 1, ctrl::Pong{} }, "02000000010000" },
		{ ctrl::Type::tun_config, { 0, sample_config(false, 0) },
		  "0400000000000c0a08001718abcdef17057800" },
		{ ctrl::Type::tun_config, { 0, sample_config(true, 2) },
		  "040000000000260a08001718abcdef17057803fd00000800000000000000000000001740"
		  "020909090009090901" },
		{ ctrl::Type::rekey, { 2, ctrl::Rekey{ 5, sample_key() } }, "0500000002002105" + key },
		{ ctrl::Type::rekey_ack, { 2, ctrl::RekeyAck{ 5, sample_key() } },
		  "0600000002002105" + key },
		{ ctrl::Type::udp_register, { 3, ctrl::UdpRegister{} }, "07000000030000" },
		{ ctrl::Type::udp_register_ack, { 3, ctrl::UdpRegisterAck{} }, "08000000030000" },
		{ ctrl::Type::udp_probe, { 4, ctrl::UdpProbe{ 0x1122334455667788 } },
		  "090000000400081122334455667788" },
		{ ctrl::Type::udp_probe_pong, { 4, ctrl::UdpProbePong{ 0x1122334455667788 } },
		  "0a0000000400081122334455667788" },
		{ ctrl::Type::fallback_notice, { 0, ctrl::FallbackNotice{ 0x0102 } },
		  "0b0000000000020102" },
		{ ctrl::Type::error, { 7, ctrl::Error{ ctrl::Code::udp_unavailable, "off" } },
		  "0c0000000700060006036f6666" },
		{ ctrl::Type::close, { 0x01020304, ctrl::Close{ ctrl::Code::shutdown } },
		  "0d0102030400020008" },
	};
}

Err decode_copy(const Bytes& wire)
{
	const Bytes exact(wire.begin(), wire.end()); // heap block of the exact size, for ASan
	ctrl::Message message;

	return ctrl::decode(exact, message);
}

} // namespace

TEST(every_type_matches_the_wire_format)
{
	for (const Sample& sample : samples())
	{
		const Bytes expected = test::from_hex(sample.wire);
		Bytes wire;
		Bytes again;
		ctrl::Message back;

		ASSERT_EQ(sample.type, ctrl::type_of(sample.message.body));
		ASSERT_EQ(Err::ok, ctrl::encode(sample.message, wire));
		ASSERT_BYTES_EQ(expected, wire);
		ASSERT_EQ(Err::ok, ctrl::decode(wire, back));
		ASSERT_EQ(sample.message.request_id, back.request_id);
		ASSERT_EQ(sample.message.body.index(), back.body.index());
		ASSERT_EQ(Err::ok, ctrl::encode(back, again));
		ASSERT_BYTES_EQ(expected, again);
	}
}

TEST(fields_are_decoded)
{
	ctrl::Message back;

	ASSERT_EQ(Err::ok, ctrl::decode(test::from_hex("0c0000000700060006036f6666"), back));
	ASSERT_EQ(ctrl::Code::udp_unavailable, std::get<ctrl::Error>(back.body).code);
	ASSERT_EQ(std::string("off"), std::get<ctrl::Error>(back.body).text);
	ASSERT_EQ(Err::ok, ctrl::decode(test::from_hex("0d00000000000200ff"), back));
	ASSERT_EQ(0xFF, static_cast<unsigned>(std::get<ctrl::Close>(back.body).reason));
}

TEST(wrong_lengths_are_rejected)
{
	for (const Sample& sample : samples())
	{
		const Bytes wire = test::from_hex(sample.wire);

		for (std::size_t length = 0; wire.size() > length; ++length)
		{
			Bytes cut(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(length));

			ASSERT_EQ(Err::protocol, decode_copy(cut));
			if (7 <= length)
			{
				cut[5] = 0;
				cut[6] = static_cast<std::uint8_t>(length - 7); // now only the payload is too short
				ASSERT_EQ(Err::protocol, decode_copy(cut));
			}
		}
		Bytes longer = wire;

		longer.push_back(0);
		ASSERT_EQ(Err::protocol, decode_copy(longer));
		++longer[6];
		ASSERT_EQ(Err::protocol, decode_copy(longer));
	}
}

TEST(unknown_types_are_rejected)
{
	for (unsigned type = 0; 256 > type; ++type)
	{
		if (0 == type || 3 == type || 0x0D < type)
		{
			ASSERT_EQ(Err::protocol,
			          decode_copy({ static_cast<std::uint8_t>(type), 0, 0, 0, 1, 0, 0 }));
		}
	}
}

TEST(random_input_never_reads_out_of_bounds)
{
	std::mt19937 random(1);
	const std::vector<Sample> all = samples();

	for (int round = 0; 20000 > round; ++round)
	{
		Bytes wire = test::from_hex(all[random() % all.size()].wire);

		for (unsigned change = random() % 4; 0 < change; --change)
		{
			wire[random() % wire.size()] = static_cast<std::uint8_t>(random());
		}
		wire.resize(wire.size() - random() % 3);
		(void)decode_copy(wire);
	}
}

TEST(failed_decode_leaves_the_output_unchanged)
{
	ctrl::Message message{ 9, ctrl::Close{ ctrl::Code::revoked } };

	ASSERT_EQ(Err::protocol, ctrl::decode(test::from_hex("01000000010001"), message));
	ASSERT_EQ(9, message.request_id);
	ASSERT_EQ(ctrl::Code::revoked, std::get<ctrl::Close>(message.body).reason);
}

TEST(long_error_text_is_cut)
{
	const ctrl::Message message{ 0, ctrl::Error{ ctrl::Code::internal, std::string(400, 'e') } };
	Bytes wire;
	ctrl::Message back;

	ASSERT_EQ(Err::ok, ctrl::encode(message, wire));
	ASSERT_EQ(7 + 3 + 255, wire.size());
	ASSERT_EQ(Err::ok, ctrl::decode(wire, back));
	ASSERT_EQ(std::string(255, 'e'), std::get<ctrl::Error>(back.body).text);
}

TEST(tun_config_round_trips_with_every_feature_combination)
{
	for (const bool with_ip6 : { false, true })
	{
		for (std::size_t dns = 0; TunConfig::MAX_DNS >= dns; ++dns)
		{
			const TunConfig config = sample_config(with_ip6, dns);
			Bytes wire;
			TunConfig back;

			ASSERT_EQ(Err::ok, encode(config, wire));
			ASSERT_EQ(12 + (with_ip6 ? 17 : 0) + (0 < dns ? 1 + 4 * dns : 0), wire.size());
			ASSERT_EQ(Err::ok, decode(wire, back));
			ASSERT_TRUE(config == back);
		}
	}
}

TEST(tun_config_bad_values_are_rejected)
{
	const auto rejects = [](std::size_t offset, std::uint8_t value)
	{
		Bytes wire;
		TunConfig back;

		ASSERT_EQ(Err::ok, encode(sample_config(true, 1), wire));
		wire[offset] = value;
		return Err::protocol == decode(wire, back);
	};

	ASSERT_TRUE(rejects(4, 16));     // prefix_len
	ASSERT_TRUE(rejects(9, 1));      // mtu 376
	ASSERT_TRUE(rejects(9, 6));      // mtu 1656
	ASSERT_TRUE(rejects(11, 0x07));  // reserved feature bit
	ASSERT_TRUE(rejects(11, 0x01));  // DNS bytes without the feature
	ASSERT_TRUE(rejects(28, 0));     // prefix6_len
	ASSERT_TRUE(rejects(28, 129));
	ASSERT_TRUE(rejects(29, 0));     // dns_count
	ASSERT_TRUE(rejects(29, 2));
	ASSERT_TRUE(!rejects(28, 128));
}

TEST(tun_config_with_bad_values_is_not_encoded)
{
	const auto refuses = [](auto change)
	{
		ctrl::Message message{ 0, sample_config(true, 1) };
		Bytes wire{ 1, 2, 3 };

		change(std::get<TunConfig>(message.body));
		return Err::invalid == ctrl::encode(message, wire) && wire.empty();
	};

	ASSERT_TRUE(refuses([](TunConfig& config) { config.prefix_len = 16; }));
	ASSERT_TRUE(refuses([](TunConfig& config) { config.mtu = 1501; }));
	ASSERT_TRUE(refuses([](TunConfig& config) { config.mtu = 575; }));
	ASSERT_TRUE(refuses([](TunConfig& config) { config.tun_ip6->prefix_len = 0; }));
	ASSERT_TRUE(refuses([](TunConfig& config) { config.dns.resize(4); }));
}

TEST(only_probes_travel_over_udp)
{
	int on_udp = 0;

	for (const Sample& sample : samples())
	{
		const bool udp = ctrl::is_allowed(sample.type, ctrl::Channel::udp);

		ASSERT_TRUE(udp != ctrl::is_allowed(sample.type, ctrl::Channel::tcp));
		on_udp += udp ? 1 : 0;
	}
	ASSERT_EQ(2, on_udp);
	ASSERT_TRUE(ctrl::is_allowed(ctrl::Type::udp_probe, ctrl::Channel::udp));
	ASSERT_TRUE(ctrl::is_allowed(ctrl::Type::udp_probe_pong, ctrl::Channel::udp));
}

TEST(names)
{
	ASSERT_EQ(std::string("HEARTBEAT"), to_string(ctrl::Type::heartbeat));
	ASSERT_EQ(std::string("UNKNOWN"), to_string(static_cast<ctrl::Type>(3)));
	ASSERT_EQ(std::string("REVOKED"), to_string(ctrl::Code::revoked));
	ASSERT_EQ(std::string("AUTH_FAILED"), to_string(static_cast<ctrl::Code>(3)));
	ASSERT_EQ(std::string("UNKNOWN"), to_string(static_cast<ctrl::Code>(1)));
	ASSERT_EQ(std::string("HELLO"), to_string(ctrl::Type::hello));
	ASSERT_EQ(std::string("WELCOME"), to_string(ctrl::Type::welcome));
	ASSERT_EQ(std::string("UNSUPPORTED"), to_string(static_cast<ctrl::Code>(13)));
}

TEST(version_3_knows_the_same_messages_except_tun_config)
{
	for (const Sample& sample : samples())
	{
		const Bytes wire = test::from_hex(sample.wire);
		ctrl::Message back;
		Bytes again;

		ASSERT_EQ(Err::ok, ctrl::decode(wire, back, proto::Version::v3));
		ASSERT_EQ(sample.message.request_id, back.request_id);
		ASSERT_EQ(sample.type, ctrl::type_of(back.body));
		if (ctrl::Type::tun_config == sample.type)
		{
			ASSERT_EQ(0, std::get<ctrl::Unsupported>(back.body).field);
			continue;
		}
		ASSERT_EQ(Err::ok, ctrl::encode(back, again));
		ASSERT_BYTES_EQ(wire, again);
	}
}

TEST(version_3_reports_unknown_types_with_their_request_id)
{
	ctrl::Message back;

	for (const unsigned type : { 0x00U, 0x03U, 0x04U, 0x0EU, 0x0FU, 0x12U, 0xFFU })
	{
		const Bytes wire{ static_cast<std::uint8_t>(type), 1, 2, 3, 4, 0, 2, 0xAA, 0xBB };

		ASSERT_EQ(Err::ok, ctrl::decode(wire, back, proto::Version::v3));
		ASSERT_EQ(0x01020304U, back.request_id);
		ASSERT_EQ(type, static_cast<unsigned>(std::get<ctrl::Unsupported>(back.body).type));
		ASSERT_EQ(0, std::get<ctrl::Unsupported>(back.body).field);
	}
	// The header must still be right.
	ASSERT_EQ(Err::protocol,
	          ctrl::decode(test::from_hex("20000000010001"), back, proto::Version::v3));
	ASSERT_EQ(Err::protocol, ctrl::decode(test::from_hex("200000000100"), back, proto::Version::v3));
	// A known type with a bad payload is still a protocol error.
	ASSERT_EQ(Err::protocol,
	          ctrl::decode(test::from_hex("0100000001000100"), back, proto::Version::v3));
}

TEST(hello_and_welcome_exist_only_in_version_3)
{
	Welcome welcome;

	welcome.tunnel = sample_config(true, 2);
	for (const ctrl::Message& message :
	     { ctrl::Message{ 0, own_hello("0.9.6") }, ctrl::Message{ 0, welcome } })
	{
		Bytes wire;
		Bytes again;
		ctrl::Message back;

		ASSERT_EQ(Err::ok, ctrl::encode(message, wire));
		ASSERT_EQ(Err::protocol, ctrl::decode(wire, back));
		ASSERT_EQ(Err::ok, ctrl::decode(wire, back, proto::Version::v3));
		ASSERT_EQ(message.body.index(), back.body.index());
		ASSERT_EQ(ctrl::type_of(message.body), ctrl::type_of(back.body));
		ASSERT_TRUE(ctrl::is_allowed(ctrl::type_of(back.body), ctrl::Channel::tcp));
		ASSERT_TRUE(!ctrl::is_allowed(ctrl::type_of(back.body), ctrl::Channel::udp));
		ASSERT_EQ(Err::ok, ctrl::encode(back, again));
		ASSERT_BYTES_EQ(wire, again);
	}
}

TEST(an_unknown_critical_field_names_itself)
{
	Bytes wire;
	ctrl::Message back;

	ASSERT_EQ(Err::ok, ctrl::encode({ 0, own_hello("0.9.6") }, wire));
	wire.insert(wire.end(), { 0x81, 0x23, 0, 0 });
	wire[6] = static_cast<std::uint8_t>(wire[6] + 4);
	ASSERT_EQ(Err::ok, ctrl::decode(wire, back, proto::Version::v3));
	ASSERT_EQ(ctrl::Type::hello, ctrl::type_of(back.body));
	ASSERT_EQ(0x0123, std::get<ctrl::Unsupported>(back.body).field);
	ASSERT_EQ(Err::invalid, ctrl::encode(back, wire)); // it is only ever received
	ASSERT_TRUE(wire.empty());
}
