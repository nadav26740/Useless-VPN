/**
 * @file test_control_module.cpp
 * @brief ControlModule: liveness, the UDP switch and fallback, and rekey, with a fake output and
 *        a hand-driven clock.
 */
#include "test_main.hpp"
#include "vpn/client/control_module.hpp"
#include "vpn/packet.hpp"

#include <algorithm>
#include <string>
#include <tuple>
#include <vector>

using namespace vpn;
using namespace vpn::client;

namespace
{

constexpr std::uint64_t T0 = 1000;
constexpr std::uint32_t LONG_INTERVAL_S = 300;

/** Records what the module asks for. */
struct FakeOutput final : public IControlOutput
{
	std::vector<ctrl::Message> tcp;
	std::vector<ctrl::Message> udp;
	std::vector<DataTransport> transports;
	std::vector<std::string> transport_reasons;
	int tls_updates = 0;
	std::vector<std::tuple<bool, bool, std::string>> switches;
	std::vector<std::string> lost_reasons;
	Err tcp_result = Err::ok;

	Err send_tcp(const ctrl::Message& message) override
	{
		tcp.push_back(message);
		return tcp_result;
	}

	Err send_udp(const ctrl::Message& message) override
	{
		udp.push_back(message);
		return Err::ok;
	}

	void use_transport(DataTransport transport, std::string_view reason) override
	{
		transports.push_back(transport);
		transport_reasons.emplace_back(reason);
	}

	Err update_tls_keys() override
	{
		++tls_updates;
		return Err::ok;
	}

	void switch_done(bool udp_wanted, bool applied, std::string_view reason) override
	{
		switches.emplace_back(udp_wanted, applied, std::string(reason));
	}

	void lost(std::string_view reason) override
	{
		lost_reasons.emplace_back(reason);
	}

	/** @return Whether the last TCP message has this type. */
	[[nodiscard]] bool last_tcp_is(ctrl::Type type) const
	{
		return !tcp.empty() && type == ctrl::type_of(tcp.back().body);
	}
};

/** A client's module, with the server's keys next to it. */
struct Fixture
{
	SessionKeys keys{ Role::client };
	SessionKeys server_keys{ Role::server };
	FakeOutput out;
	NetTimings timings;
	ControlModule control;

	explicit Fixture(std::uint32_t rekey_interval_s = LONG_INTERVAL_S)
	    : control(install(keys, server_keys), out, timings, rekey_interval_s, T0)
	{
	}

	static SessionKeys& install(SessionKeys& client, SessionKeys& server)
	{
		crypto::SecretKey secret;

		std::ranges::fill(secret.span(), 7);
		EXPECT_EQ(Err::ok, client.install_initial(secret));
		EXPECT_EQ(Err::ok, server.install_initial(secret));
		return client;
	}

	/** @brief Runs the UDP switch to the end with good answers. */
	void switch_to_udp(std::uint64_t now)
	{
		ASSERT_EQ(Err::ok, control.set_udp(true, now));
		ASSERT_TRUE(out.last_tcp_is(ctrl::Type::udp_register));
		control.on_valid(ctrl::Channel::tcp, now);
		control.on_message({ out.tcp.back().request_id, ctrl::UdpRegisterAck{} }, now);
		ASSERT_EQ(1U, out.udp.size());
		const auto& probe = std::get<ctrl::UdpProbe>(out.udp.back().body);

		control.on_valid(ctrl::Channel::udp, now);
		control.on_message({ out.udp.back().request_id, ctrl::UdpProbePong{ probe.nonce } }, now);
		ASSERT_TRUE(DataTransport::udp == control.transport());
	}
};

/** @brief Seals a packet with one side's keys and opens it with the other's. */
bool crosses(SessionKeys& from, SessionKeys& to, std::uint64_t now)
{
	PacketCodec sealer(from);
	PacketCodec opener(to);
	PacketBuffer buffer;
	PacketKind kind = PacketKind::control;

	*buffer.append(1) = 0x45;
	return Err::ok == sealer.seal(buffer, PacketKind::tunnel) &&
	       Err::ok == opener.open(buffer, now, kind) && PacketKind::tunnel == kind;
}

} // namespace

TEST(a_quiet_tcp_channel_gets_a_heartbeat_then_dies)
{
	Fixture f;

	f.control.tick(T0 + f.timings.quiet_ms - 1);
	ASSERT_TRUE(f.out.tcp.empty());
	f.control.tick(T0 + f.timings.quiet_ms);
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::heartbeat));
	ASSERT_TRUE(0U != f.out.tcp.back().request_id);
	f.control.tick(T0 + f.timings.quiet_ms + 1000);
	ASSERT_EQ(1U, f.out.tcp.size()); // one per quiet period

	const std::uint64_t pong = T0 + 15000;

	f.control.on_valid(ctrl::Channel::tcp, pong);
	f.control.on_message({ f.out.tcp.back().request_id, ctrl::Pong{} }, pong);
	f.control.tick(pong + f.timings.dead_ms - 1);
	ASSERT_TRUE(f.out.lost_reasons.empty());
	f.control.tick(pong + f.timings.dead_ms);
	ASSERT_EQ(1U, f.out.lost_reasons.size());
	f.control.tick(pong + f.timings.dead_ms + 1000);
	ASSERT_EQ(1U, f.out.lost_reasons.size()); // reported once
}

TEST(the_udp_switch_registers_probes_and_moves_data)
{
	Fixture f;

	f.switch_to_udp(T0);
	ASSERT_EQ(1U, f.out.transports.size());
	ASSERT_TRUE(DataTransport::udp == f.out.transports[0]);
	ASSERT_EQ("udp_enabled", f.out.transport_reasons[0]);
	ASSERT_EQ(1U, f.out.switches.size());
	ASSERT_TRUE(std::make_tuple(true, true, std::string()) == f.out.switches[0]);
	ASSERT_TRUE(!f.control.switching());
}

TEST(a_second_switch_while_one_runs_is_busy)
{
	Fixture f;

	ASSERT_EQ(Err::ok, f.control.set_udp(true, T0));
	ASSERT_EQ(Err::busy, f.control.set_udp(false, T0));
	ASSERT_TRUE(f.control.switching());
}

TEST(a_refused_udp_register_falls_back_with_a_notice)
{
	Fixture f;

	ASSERT_EQ(Err::ok, f.control.set_udp(true, T0));
	const std::uint32_t id = f.out.tcp.back().request_id;

	f.control.on_message({ id, ctrl::Error{ ctrl::Code::udp_unavailable, {} } }, T0);
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::fallback_notice));
	ASSERT_EQ(static_cast<std::uint16_t>(ctrl::Code::udp_unavailable),
	          std::get<ctrl::FallbackNotice>(f.out.tcp.back().body).reason);
	ASSERT_EQ(1U, f.out.switches.size());
	ASSERT_TRUE(!std::get<1>(f.out.switches[0]));
	ASSERT_TRUE(DataTransport::tcp == f.control.transport());
	ASSERT_TRUE(f.out.transports.empty());
	ASSERT_TRUE(f.out.lost_reasons.empty()); // the session goes on
}

TEST(a_missing_probe_pong_falls_back)
{
	Fixture f;

	ASSERT_EQ(Err::ok, f.control.set_udp(true, T0));
	f.control.on_message({ f.out.tcp.back().request_id, ctrl::UdpRegisterAck{} }, T0 + 100);
	f.control.on_valid(ctrl::Channel::tcp, T0 + 100);
	f.control.tick(T0 + 100 + f.timings.probe_timeout_ms - 1);
	ASSERT_TRUE(f.control.switching());
	f.control.tick(T0 + 100 + f.timings.probe_timeout_ms);
	ASSERT_TRUE(!f.control.switching());
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::fallback_notice));
	ASSERT_TRUE(!std::get<1>(f.out.switches.at(0)));
}

TEST(no_answer_to_udp_register_falls_back)
{
	Fixture f;

	ASSERT_EQ(Err::ok, f.control.set_udp(true, T0));
	f.control.tick(T0 + f.timings.switch_timeout_ms);
	ASSERT_TRUE(!f.control.switching());
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::fallback_notice));
}

TEST(a_wrong_probe_nonce_does_not_finish_the_switch)
{
	Fixture f;

	ASSERT_EQ(Err::ok, f.control.set_udp(true, T0));
	f.control.on_message({ f.out.tcp.back().request_id, ctrl::UdpRegisterAck{} }, T0);
	const auto& probe = std::get<ctrl::UdpProbe>(f.out.udp.back().body);

	f.control.on_message({ 0, ctrl::UdpProbePong{ probe.nonce + 1 } }, T0);
	ASSERT_TRUE(f.control.switching());
	ASSERT_TRUE(DataTransport::tcp == f.control.transport());
}

TEST(turning_udp_off_sends_fallback_reason_0)
{
	Fixture f;

	f.switch_to_udp(T0);
	ASSERT_EQ(Err::ok, f.control.set_udp(false, T0 + 10));
	ASSERT_TRUE(DataTransport::tcp == f.control.transport());
	ASSERT_TRUE(DataTransport::tcp == f.out.transports.back());
	ASSERT_EQ("udp_disabled", f.out.transport_reasons.back());
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::fallback_notice));
	ASSERT_EQ(0U, std::get<ctrl::FallbackNotice>(f.out.tcp.back().body).reason);
	ASSERT_TRUE(std::make_tuple(false, true, std::string()) == f.out.switches.back());

	// Asking for what is already true finishes at once.
	ASSERT_EQ(Err::ok, f.control.set_udp(false, T0 + 20));
	ASSERT_TRUE(std::make_tuple(false, true, std::string()) == f.out.switches.back());
}

TEST(a_dead_udp_channel_falls_back_to_tcp_without_reconnecting)
{
	Fixture f;

	f.switch_to_udp(T0);
	const std::size_t probes = f.out.udp.size();
	const std::uint64_t quiet = T0 + f.timings.quiet_ms;

	f.control.on_valid(ctrl::Channel::tcp, quiet);
	f.control.tick(quiet);
	ASSERT_EQ(probes + 1, f.out.udp.size()); // UDP_PROBE after QUIET
	ASSERT_TRUE(ctrl::Type::udp_probe == ctrl::type_of(f.out.udp.back().body));

	const std::uint64_t dead = T0 + f.timings.dead_ms;

	f.control.on_valid(ctrl::Channel::tcp, dead);
	f.control.tick(dead);
	ASSERT_TRUE(DataTransport::tcp == f.control.transport());
	ASSERT_TRUE(DataTransport::tcp == f.out.transports.back());
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::fallback_notice));
	ASSERT_EQ(static_cast<std::uint16_t>(ctrl::Code::timeout),
	          std::get<ctrl::FallbackNotice>(f.out.tcp.back().body).reason);
	ASSERT_EQ(std::string("fallback ") + ctrl::to_string(ctrl::Code::timeout),
	          f.out.transport_reasons.back());
	ASSERT_TRUE(f.out.lost_reasons.empty());
}

TEST(a_rekey_over_tcp_renews_only_tls)
{
	Fixture f(1);

	f.control.tick(T0 + 999);
	ASSERT_EQ(0, f.out.tls_updates);
	f.control.tick(T0 + 1000);
	ASSERT_EQ(1, f.out.tls_updates);
	ASSERT_TRUE(f.out.tcp.empty());
	ASSERT_TRUE(!f.control.rekeying());
}

TEST(a_rekey_over_udp_makes_keys_both_sides_share)
{
	Fixture f(1);

	f.switch_to_udp(T0);
	const std::uint64_t now = T0 + 1000;

	f.control.on_valid(ctrl::Channel::udp, now);
	f.control.tick(now);
	ASSERT_EQ(1, f.out.tls_updates);
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::rekey));
	ASSERT_TRUE(f.control.rekeying());
	ASSERT_EQ(Err::busy, f.control.set_udp(false, now)); // one thing at a time
	const ctrl::Message request = f.out.tcp.back();
	const auto& rekey = std::get<ctrl::Rekey>(request.body);
	crypto::SecretKey server_secret;
	crypto::PublicKey server_pub{};
	crypto::SecretKey shared;

	ASSERT_EQ(1U, rekey.new_key_id);
	ASSERT_EQ(Err::ok, crypto::x25519_keypair(server_secret, server_pub));
	ASSERT_EQ(Err::ok, crypto::x25519_shared(server_secret, rekey.eph_pub, shared));
	ASSERT_EQ(Err::ok, f.server_keys.rekey(shared, 1));

	const std::size_t probes = f.out.udp.size();

	f.control.on_message({ request.request_id, ctrl::RekeyAck{ 1, server_pub } }, now);
	ASSERT_EQ(1U, f.keys.key_id());
	ASSERT_EQ(probes + 1, f.out.udp.size()); // a probe under the new key at once
	ASSERT_TRUE(crosses(f.keys, f.server_keys, now));      // the server confirms
	f.control.tick(now + f.timings.rekey_probe_ms);
	ASSERT_EQ(probes + 2, f.out.udp.size()); // repeated until a packet comes back
	ASSERT_TRUE(f.control.rekeying());

	ASSERT_TRUE(crosses(f.server_keys, f.keys, now + 1500)); // the client confirms
	f.control.on_valid(ctrl::Channel::udp, now + 1500);
	f.control.tick(now + 1500);
	ASSERT_TRUE(!f.control.rekeying());
	ASSERT_TRUE(f.out.lost_reasons.empty());
}

TEST(rekey_failed_is_retried_later)
{
	Fixture f(1);

	f.switch_to_udp(T0);
	std::uint64_t now = T0 + 1000;

	f.control.on_valid(ctrl::Channel::udp, now);
	f.control.tick(now);
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::rekey));
	f.control.on_message({ f.out.tcp.back().request_id, ctrl::Error{ ctrl::Code::rekey_failed, {} } },
	                     now);
	ASSERT_TRUE(!f.control.rekeying());
	const std::size_t sent = f.out.tcp.size();

	now += 1000;
	f.control.on_valid(ctrl::Channel::tcp, now);
	f.control.on_valid(ctrl::Channel::udp, now);
	f.control.tick(now);
	ASSERT_EQ(sent, f.out.tcp.size()); // not yet

	now = T0 + 1000 + f.timings.quiet_ms;
	f.control.on_valid(ctrl::Channel::tcp, now);
	f.control.on_valid(ctrl::Channel::udp, now);
	f.control.tick(now);
	ASSERT_TRUE(f.out.last_tcp_is(ctrl::Type::rekey));
	ASSERT_EQ(1U, std::get<ctrl::Rekey>(f.out.tcp.back().body).new_key_id);
}

TEST(no_rekey_ack_loses_the_connection)
{
	Fixture f(1);

	f.switch_to_udp(T0);
	const std::uint64_t now = T0 + 1000;

	f.control.tick(now);
	ASSERT_TRUE(f.control.rekeying());
	f.control.on_valid(ctrl::Channel::tcp, now + f.timings.rekey_timeout_ms);
	f.control.on_valid(ctrl::Channel::udp, now + f.timings.rekey_timeout_ms);
	f.control.tick(now + f.timings.rekey_timeout_ms);
	ASSERT_EQ(1U, f.out.lost_reasons.size());
}

TEST(close_or_a_fatal_error_from_the_server_loses_the_connection)
{
	Fixture closing;

	closing.control.on_message({ 0, ctrl::Close{ ctrl::Code::shutdown } }, T0);
	ASSERT_EQ(1U, closing.out.lost_reasons.size());
	ASSERT_TRUE(std::string::npos != closing.out.lost_reasons[0].find("SHUTDOWN") ||
	            std::string::npos != closing.out.lost_reasons[0].find("shutdown"));

	Fixture failing;

	failing.control.on_message({ 9, ctrl::Error{ ctrl::Code::internal, {} } }, T0);
	ASSERT_TRUE(failing.out.lost_reasons.empty()); // refuses only request 9
	failing.control.on_message({ 0, ctrl::Error{ ctrl::Code::revoked, {} } }, T0);
	ASSERT_EQ(1U, failing.out.lost_reasons.size());
	ASSERT_TRUE(failing.out.tcp.empty()); // nothing is sent back
}

TEST(an_unexpected_message_is_a_protocol_error)
{
	Fixture f;

	f.control.on_message({ 0, TunConfig{} }, T0);
	ASSERT_EQ(2U, f.out.tcp.size());
	ASSERT_TRUE(ctrl::Code::protocol_error == std::get<ctrl::Error>(f.out.tcp[0].body).code);
	ASSERT_EQ(0U, f.out.tcp[0].request_id);
	ASSERT_TRUE(ctrl::Code::protocol_error == std::get<ctrl::Close>(f.out.tcp[1].body).reason);
	ASSERT_EQ(1U, f.out.lost_reasons.size());
}

TEST(a_broken_tcp_write_loses_the_connection)
{
	Fixture f;

	f.out.tcp_result = Err::closed;
	f.control.tick(T0 + f.timings.quiet_ms);
	ASSERT_EQ(1U, f.out.lost_reasons.size());
	ASSERT_EQ(Err::ok, f.control.set_udp(true, T0 + f.timings.quiet_ms));
	ASSERT_EQ(1U, f.out.lost_reasons.size());
}
