#include "test_main.h"
#include "vpn/error.h"
#include "vpn/framing.h"

typedef struct
{
	int count;
	size_t lens[16];
	uint8_t first[16];
	uint8_t last[16];
	int stop_after;
} sink_t;

static int collect(void* ctx, uint8_t* body, size_t len)
{
	sink_t* s = ctx;

	if (16 > s->count)
	{
		s->lens[s->count] = len;
		s->first[s->count] = body[0];
		s->last[s->count] = body[len - 1];
	}
	++s->count;
	return (0 != s->stop_after && s->count == s->stop_after) ? 42 : 0;
}

static size_t put_frame(uint8_t* out, size_t body_len, uint8_t fill)
{
	out[0] = (uint8_t)(body_len >> 8);
	out[1] = (uint8_t)body_len;
	memset(out + 2, fill, body_len);
	out[2 + body_len - 1] = (uint8_t)(fill + 1);
	return 2 + body_len;
}

TEST(two_frames_in_one_read)
{
	tcp_framer_t* f = FRAME_TcpCreate();
	uint8_t wire[64];
	size_t n = 0;
	sink_t s;

	memset(&s, 0, sizeof(s));
	n += put_frame(wire + n, 5, 0x10);
	n += put_frame(wire + n, 9, 0x20);
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire, n, collect, &s));
	ASSERT_EQ_INT(2, s.count);
	ASSERT_EQ_INT(5, s.lens[0]);
	ASSERT_EQ_INT(0x10, s.first[0]);
	ASSERT_EQ_INT(0x11, s.last[0]);
	ASSERT_EQ_INT(9, s.lens[1]);
	ASSERT_EQ_INT(0x21, s.last[1]);
	FRAME_TcpDestroy(f);
}

TEST(split_byte_by_byte)
{
	tcp_framer_t* f = FRAME_TcpCreate();
	uint8_t wire[5000];
	size_t n = 0;
	size_t i = 0;
	sink_t s;

	memset(&s, 0, sizeof(s));
	n += put_frame(wire + n, 300, 0x30);
	n += put_frame(wire + n, 1, 0x40);
	n += put_frame(wire + n, 4096 - 1000, 0x50);
	for (i = 0; n > i; ++i)
	{
		ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire + i, 1, collect, &s));
	}
	ASSERT_EQ_INT(3, s.count);
	ASSERT_EQ_INT(300, s.lens[0]);
	ASSERT_EQ_INT(0x31, s.last[0]);
	ASSERT_EQ_INT(1, s.lens[1]);
	ASSERT_EQ_INT(0x41, s.first[1]);
	ASSERT_EQ_INT(3096, s.lens[2]);
	ASSERT_EQ_INT(0x51, s.last[2]);
	FRAME_TcpDestroy(f);
}

TEST(split_across_reads_mixed)
{
	tcp_framer_t* f = FRAME_TcpCreate();
	uint8_t wire[9000];
	size_t n = 0;
	sink_t s;

	memset(&s, 0, sizeof(s));
	n += put_frame(wire + n, 4096, 0x60);
	n += put_frame(wire + n, 10, 0x70);
	n += put_frame(wire + n, 20, 0x80);
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire, 3, collect, &s));
	ASSERT_EQ_INT(0, s.count);
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire + 3, 4096 + 2 + 2 + 3, collect, &s));
	ASSERT_EQ_INT(1, s.count);
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire + 4106, n - 4106, collect, &s));
	ASSERT_EQ_INT(3, s.count);
	ASSERT_EQ_INT(4096, s.lens[0]);
	ASSERT_EQ_INT(10, s.lens[1]);
	ASSERT_EQ_INT(0x71, s.last[1]);
	ASSERT_EQ_INT(20, s.lens[2]);
	FRAME_TcpDestroy(f);
}

TEST(zero_length_is_error)
{
	tcp_framer_t* f = FRAME_TcpCreate();
	uint8_t wire[4] = { 0, 0, 1, 2 };
	sink_t s;

	memset(&s, 0, sizeof(s));
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_TcpFeed(f, wire, sizeof(wire), collect, &s));
	ASSERT_EQ_INT(0, s.count);
	/* stays failed until reset */
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_TcpFeed(f, wire + 2, 2, collect, &s));
	FRAME_TcpReset(f);
	wire[1] = 1;
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire, 3, collect, &s));
	ASSERT_EQ_INT(1, s.count);
	/* split zero length */
	wire[1] = 0;
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire, 1, collect, &s));
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_TcpFeed(f, wire + 1, 1, collect, &s));
	FRAME_TcpDestroy(f);
}

TEST(too_long_is_error)
{
	tcp_framer_t* f = FRAME_TcpCreate();
	uint8_t wire[2] = { 0x10, 0x01 }; /* 4097 */
	sink_t s;

	memset(&s, 0, sizeof(s));
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_TcpFeed(f, wire, 2, collect, &s));
	FRAME_TcpReset(f);
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpFeed(f, wire, 1, collect, &s));
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_TcpFeed(f, wire + 1, 1, collect, &s));
	FRAME_TcpReset(f);
	wire[0] = 0xFF;
	wire[1] = 0xFF;
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_TcpFeed(f, wire, 2, collect, &s));
	ASSERT_EQ_INT(0, s.count);
	FRAME_TcpDestroy(f);
}

TEST(callback_can_stop)
{
	tcp_framer_t* f = FRAME_TcpCreate();
	uint8_t wire[64];
	size_t n = 0;
	sink_t s;

	memset(&s, 0, sizeof(s));
	s.stop_after = 1;
	n += put_frame(wire + n, 3, 1);
	n += put_frame(wire + n, 3, 2);
	ASSERT_EQ_INT(42, FRAME_TcpFeed(f, wire, n, collect, &s));
	ASSERT_EQ_INT(1, s.count);
	FRAME_TcpDestroy(f);
}

TEST(tcp_encapsulate)
{
	uint8_t mem[5000];
	packet_buffer_t b;

	BUF_Init(&b, mem, sizeof(mem), 4);
	memset(BUF_Put(&b, 300), 7, 300);
	ASSERT_EQ_INT(VPN_OK, FRAME_TcpEncapsulate(&b));
	ASSERT_EQ_INT(302, b.len);
	ASSERT_EQ_INT(0x01, BUF_Data(&b)[0]);
	ASSERT_EQ_INT(0x2C, BUF_Data(&b)[1]);
	BUF_Init(&b, mem, sizeof(mem), 1);
	BUF_Put(&b, 10);
	ASSERT_EQ_INT(VPN_EINVAL, FRAME_TcpEncapsulate(&b));
	BUF_Init(&b, mem, sizeof(mem), 2);
	ASSERT_EQ_INT(VPN_EINVAL, FRAME_TcpEncapsulate(&b));
	BUF_Put(&b, 4097);
	ASSERT_EQ_INT(VPN_EINVAL, FRAME_TcpEncapsulate(&b));
}

TEST(udp_session_id_prefix)
{
	uint8_t mem[64];
	packet_buffer_t b;
	uint32_t sid = 0;

	BUF_Init(&b, mem, sizeof(mem), 16);
	memset(BUF_Put(&b, 26), 0xEE, 26);
	ASSERT_EQ_INT(VPN_OK, FRAME_UdpEncapsulate(&b, 0xDEADBE07u));
	ASSERT_EQ_INT(30, b.len);
	ASSERT_EQ_INT(0xDE, BUF_Data(&b)[0]);
	ASSERT_EQ_INT(0x07, BUF_Data(&b)[3]);
	ASSERT_EQ_INT(VPN_OK, FRAME_UdpDecapsulate(&b, &sid));
	ASSERT_TRUE(0xDEADBE07u == sid);
	ASSERT_EQ_INT(26, b.len);
	ASSERT_EQ_INT(0xEE, BUF_Data(&b)[0]);
	BUF_Init(&b, mem, sizeof(mem), 2);
	ASSERT_EQ_INT(VPN_EINVAL, FRAME_UdpEncapsulate(&b, 1));
	BUF_Put(&b, 3);
	ASSERT_EQ_INT(VPN_EPROTO, FRAME_UdpDecapsulate(&b, &sid));
}
