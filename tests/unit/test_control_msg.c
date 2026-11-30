#include "test_main.h"
#include "vpn/control_msg.h"
#include "vpn/error.h"

static int round_trip(const ctrl_msg_t* in, ctrl_msg_t* out, size_t* size)
{
	uint8_t buf[CTRL_MAX_SIZE];
	int rc = CTRL_Encode(in, buf, sizeof(buf), size);

	if (VPN_OK != rc)
	{
		return rc;
	}
	if (*size != CTRL_EncodedSize(in))
	{
		return -100;
	}
	return CTRL_Decode(buf, *size, out);
}

static tun_config_t base_config(void)
{
	tun_config_t cfg;

	memset(&cfg, 0, sizeof(cfg));
	cfg.tun_ip[0] = 10;
	cfg.tun_ip[1] = 8;
	cfg.tun_ip[3] = 23;
	cfg.prefix_len = 24;
	cfg.session_id = 0xABCDEF17u;
	cfg.mtu = 1400;
	return cfg;
}

TEST(empty_payload_types)
{
	const ctrl_type_t types[] = { CTRL_HEARTBEAT, CTRL_PONG, CTRL_UDP_REGISTER,
		                          CTRL_UDP_REGISTER_ACK };
	size_t i = 0;

	for (i = 0; 4 > i; ++i)
	{
		ctrl_msg_t m;
		ctrl_msg_t back;
		size_t size = 0;

		memset(&m, 0, sizeof(m));
		m.type = types[i];
		m.request_id = (uint32_t)(i + 1);
		ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
		ASSERT_EQ_INT(CTRL_HEADER_SIZE, size);
		ASSERT_EQ_INT(types[i], back.type);
		ASSERT_EQ_INT(i + 1, back.request_id);
	}
}

TEST(wire_layout_header)
{
	ctrl_msg_t m;
	uint8_t buf[64];
	size_t size = 0;
	const uint8_t expected[] = { 0x0D, 0x01, 0x02, 0x03, 0x04, 0x00, 0x02, 0x00, 0x08 };

	memset(&m, 0, sizeof(m));
	m.type = CTRL_CLOSE;
	m.request_id = 0x01020304u;
	m.u.reason = CTRL_CODE_SHUTDOWN;
	ASSERT_EQ_INT(VPN_OK, CTRL_Encode(&m, buf, sizeof(buf), &size));
	ASSERT_EQ_INT(sizeof(expected), size);
	ASSERT_MEM_EQ(expected, buf, sizeof(expected));
}

TEST(fixed_payload_types)
{
	ctrl_msg_t m;
	ctrl_msg_t back;
	size_t size = 0;
	int i = 0;

	memset(&m, 0, sizeof(m));
	m.type = CTRL_CLIENT_AUTH;
	m.request_id = 1;
	for (i = 0; 32 > i; ++i)
	{
		m.u.client_auth.client_pub[i] = (uint8_t)i;
	}
	for (i = 0; 64 > i; ++i)
	{
		m.u.client_auth.sig[i] = (uint8_t)(200 - i);
	}
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(7 + 96, size);
	ASSERT_MEM_EQ(m.u.client_auth.client_pub, back.u.client_auth.client_pub, 32);
	ASSERT_MEM_EQ(m.u.client_auth.sig, back.u.client_auth.sig, 64);

	m.type = CTRL_REKEY;
	m.u.rekey.new_key_id = 5;
	memset(m.u.rekey.eph_pub, 0x7E, 32);
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(7 + 33, size);
	ASSERT_EQ_INT(5, back.u.rekey.new_key_id);
	ASSERT_MEM_EQ(m.u.rekey.eph_pub, back.u.rekey.eph_pub, 32);
	m.type = CTRL_REKEY_ACK;
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(CTRL_REKEY_ACK, back.type);

	m.type = CTRL_UDP_PROBE;
	m.u.probe_nonce = UINT64_C(0x1122334455667788);
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(7 + 8, size);
	ASSERT_TRUE(m.u.probe_nonce == back.u.probe_nonce);
	m.type = CTRL_UDP_PROBE_PONG;
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_TRUE(m.u.probe_nonce == back.u.probe_nonce);

	m.type = CTRL_FALLBACK_NOTICE;
	m.u.reason = 0x0102;
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(7 + 2, size);
	ASSERT_EQ_INT(0x0102, back.u.reason);
	m.type = CTRL_CLOSE;
	m.u.reason = CTRL_CODE_REVOKED;
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(CTRL_CODE_REVOKED, back.u.reason);
}

TEST(error_message)
{
	ctrl_msg_t m;
	ctrl_msg_t back;
	size_t size = 0;
	char long_text[400];

	CTRL_MakeError(&m, 7, CTRL_CODE_UDP_UNAVAILABLE, "udp disabled");
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(7 + 3 + 12, size);
	ASSERT_EQ_INT(7, back.request_id);
	ASSERT_EQ_INT(CTRL_CODE_UDP_UNAVAILABLE, back.u.error.code);
	ASSERT_TRUE(0 == strcmp("udp disabled", back.u.error.text));

	CTRL_MakeError(&m, 0, CTRL_CODE_AUTH_FAILED, NULL);
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(10, size);
	ASSERT_EQ_INT(0, back.u.error.text_len);

	memset(long_text, 'e', sizeof(long_text) - 1);
	long_text[sizeof(long_text) - 1] = '\0';
	CTRL_MakeError(&m, 0, CTRL_CODE_INTERNAL, long_text);
	ASSERT_EQ_INT(255, m.u.error.text_len);
	ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
	ASSERT_EQ_INT(7 + 3 + 255, size);
}

TEST(tun_config_four_feature_combinations)
{
	const size_t expected_payload[4] = { 12, 29, 12 + 1 + 4 * 2, 29 + 1 + 4 * 3 };
	int combo = 0;

	for (combo = 0; 4 > combo; ++combo)
	{
		ctrl_msg_t m;
		ctrl_msg_t back;
		size_t size = 0;

		memset(&m, 0, sizeof(m));
		m.type = CTRL_TUN_CONFIG;
		m.u.tun_config = base_config();
		if (0 != (combo & 1))
		{
			m.u.tun_config.features |= TUNCFG_FEATURE_IPV6;
			m.u.tun_config.tun_ip6[0] = 0xfd;
			m.u.tun_config.tun_ip6[3] = 0x08;
			m.u.tun_config.tun_ip6[15] = 0x17;
			m.u.tun_config.prefix6_len = 64;
		}
		if (0 != (combo & 2))
		{
			m.u.tun_config.features |= TUNCFG_FEATURE_DNS;
			m.u.tun_config.dns_count = (0 != (combo & 1)) ? 3 : 2;
			m.u.tun_config.dns[0][0] = 1;
			m.u.tun_config.dns[1][0] = 9;
			m.u.tun_config.dns[2][0] = 8;
		}
		ASSERT_EQ_INT(VPN_OK, round_trip(&m, &back, &size));
		ASSERT_EQ_INT(CTRL_HEADER_SIZE + expected_payload[combo], size);
		ASSERT_MEM_EQ(m.u.tun_config.tun_ip, back.u.tun_config.tun_ip, 4);
		ASSERT_EQ_INT(24, back.u.tun_config.prefix_len);
		ASSERT_TRUE(0xABCDEF17u == back.u.tun_config.session_id);
		ASSERT_EQ_INT(1400, back.u.tun_config.mtu);
		ASSERT_EQ_INT(m.u.tun_config.features, back.u.tun_config.features);
		if (0 != (combo & 1))
		{
			ASSERT_TRUE(TUNCFG_HasIpv6(&back.u.tun_config));
			ASSERT_MEM_EQ(m.u.tun_config.tun_ip6, back.u.tun_config.tun_ip6, 16);
			ASSERT_EQ_INT(64, back.u.tun_config.prefix6_len);
		}
		if (0 != (combo & 2))
		{
			ASSERT_TRUE(TUNCFG_HasDns(&back.u.tun_config));
			ASSERT_EQ_INT(m.u.tun_config.dns_count, back.u.tun_config.dns_count);
			ASSERT_MEM_EQ(m.u.tun_config.dns, back.u.tun_config.dns,
			              4 * (size_t)m.u.tun_config.dns_count);
		}
	}
}

TEST(tun_config_invalid_rejected)
{
	tun_config_t cfg = base_config();
	tun_config_t back;
	uint8_t buf[TUNCFG_MAX_SIZE + 4];
	size_t n = 0;

	ASSERT_EQ_INT(VPN_OK, TUNCFG_Encode(&cfg, buf, sizeof(buf), &n));
	ASSERT_EQ_INT(VPN_EPROTO, TUNCFG_Decode(buf, n - 1, &back));
	ASSERT_EQ_INT(VPN_EPROTO, TUNCFG_Decode(buf, n + 1, &back));
	buf[11] = TUNCFG_FEATURE_DNS; /* claims DNS but no bytes follow */
	ASSERT_EQ_INT(VPN_EPROTO, TUNCFG_Decode(buf, n, &back));
	buf[11] = 0x04; /* reserved bit */
	ASSERT_EQ_INT(VPN_EPROTO, TUNCFG_Decode(buf, n, &back));
	buf[11] = 0;
	buf[9] = 0x01; /* mtu 256..511 */
	buf[10] = 0x00;
	ASSERT_EQ_INT(VPN_EPROTO, TUNCFG_Decode(buf, n, &back));
	cfg.mtu = 1501;
	ASSERT_EQ_INT(VPN_EINVAL, TUNCFG_Encode(&cfg, buf, sizeof(buf), &n));
	cfg = base_config();
	cfg.features = TUNCFG_FEATURE_DNS;
	cfg.dns_count = 4;
	ASSERT_EQ_INT(VPN_EINVAL, TUNCFG_Encode(&cfg, buf, sizeof(buf), &n));
	cfg.dns_count = 0;
	ASSERT_EQ_INT(VPN_EINVAL, TUNCFG_Encode(&cfg, buf, sizeof(buf), &n));
	cfg = base_config();
	cfg.prefix_len = 16;
	ASSERT_EQ_INT(VPN_EINVAL, TUNCFG_Encode(&cfg, buf, sizeof(buf), &n));
	cfg = base_config();
	ASSERT_EQ_INT(VPN_EINVAL, TUNCFG_Encode(&cfg, buf, 11, &n));
}

TEST(wrong_payload_len_rejected)
{
	ctrl_msg_t m;
	ctrl_msg_t back;
	uint8_t buf[CTRL_MAX_SIZE];
	size_t size = 0;

	memset(&m, 0, sizeof(m));
	m.type = CTRL_UDP_PROBE;
	ASSERT_EQ_INT(VPN_OK, CTRL_Encode(&m, buf, sizeof(buf), &size));
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, size - 1, &back));
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, size + 1, &back));
	/* payload_len consistent with the bytes, but wrong for the type */
	buf[6] = 7;
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, size - 1, &back));
	/* HEARTBEAT with a payload */
	buf[0] = CTRL_HEARTBEAT;
	buf[6] = 1;
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, 8, &back));
	/* ERROR whose text_len doesn't match payload_len */
	CTRL_MakeError(&m, 0, CTRL_CODE_INTERNAL, "abc");
	ASSERT_EQ_INT(VPN_OK, CTRL_Encode(&m, buf, sizeof(buf), &size));
	buf[CTRL_HEADER_SIZE + 2] = 4;
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, size, &back));
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, 6, &back));
}

TEST(unknown_types_rejected)
{
	uint8_t buf[CTRL_HEADER_SIZE] = { 0 };
	ctrl_msg_t back;
	ctrl_msg_t m;
	size_t size = 0;
	int t = 0;

	for (t = 0x0E; 0xFF >= t; ++t)
	{
		buf[0] = (uint8_t)t;
		ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, sizeof(buf), &back));
	}
	buf[0] = 0x00;
	ASSERT_EQ_INT(VPN_EPROTO, CTRL_Decode(buf, sizeof(buf), &back));
	memset(&m, 0, sizeof(m));
	m.type = (ctrl_type_t)0x0E;
	ASSERT_EQ_INT(VPN_EINVAL, CTRL_Encode(&m, buf, sizeof(buf), &size));
	ASSERT_EQ_INT(0, CTRL_EncodedSize(&m));
}

TEST(names)
{
	ASSERT_TRUE(0 == strcmp("HEARTBEAT", CTRL_TypeName(CTRL_HEARTBEAT)));
	ASSERT_TRUE(0 == strcmp("CLOSE", CTRL_TypeName(CTRL_CLOSE)));
	ASSERT_TRUE(0 == strcmp("UNKNOWN", CTRL_TypeName(0x0E)));
	ASSERT_TRUE(0 == strcmp("REVOKED", CTRL_CodeName(CTRL_CODE_REVOKED)));
	ASSERT_TRUE(0 == strcmp("AUTH_FAILED", CTRL_CodeName(3)));
	ASSERT_TRUE(0 == strcmp("UNKNOWN", CTRL_CodeName(13)));
}
