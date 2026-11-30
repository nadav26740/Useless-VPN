#include "test_main.h"
#include "vpn/bridge.h"
#include "vpn/error.h"

#include <pthread.h>
#include <sched.h>
#include <stdlib.h>

#define N_MESSAGES 5000
#define T_DATA 1
#define T_STOP 2

typedef struct
{
	bridge_t* bridge;
	uv_loop_t loop;
	uint32_t expected;
	int bad;
	int handled;
} side_t;

static int* box(int v)
{
	int* p = malloc(sizeof(int));

	*p = v;
	return p;
}

static void worker_handler(void* ctx, bridge_msg_t* msg)
{
	side_t* w = ctx;

	if (T_STOP == msg->type)
	{
		free(msg->payload);
		BRIDGE_Detach(w->bridge, BRIDGE_SIDE_WORKER);
		return;
	}
	if (NULL == msg->payload || (int)w->expected != *(int*)msg->payload)
	{
		++w->bad;
	}
	++w->expected;
	++w->handled;
	/* echo it back to main, reusing the payload */
	while (VPN_EBUSY == BRIDGE_Post(w->bridge, T_DATA, msg->payload, msg->len))
	{
		sched_yield(); /* main drains concurrently */
	}
}

static void main_handler(void* ctx, bridge_msg_t* msg)
{
	side_t* m = ctx;

	if (NULL == msg->payload || (int)m->expected != *(int*)msg->payload)
	{
		++m->bad;
	}
	free(msg->payload);
	++m->expected;
	++m->handled;
	if (N_MESSAGES == m->handled)
	{
		BRIDGE_Send(m->bridge, T_STOP, NULL, 0);
		BRIDGE_Detach(m->bridge, BRIDGE_SIDE_MAIN);
	}
}

static void* worker_thread(void* p)
{
	side_t* w = p;

	uv_loop_init(&w->loop);
	BRIDGE_Attach(w->bridge, BRIDGE_SIDE_WORKER, &w->loop, worker_handler, w);
	uv_run(&w->loop, UV_RUN_DEFAULT);
	uv_loop_close(&w->loop);
	return NULL;
}

TEST(messages_cross_both_ways_in_order)
{
	side_t m;
	side_t w;
	pthread_t t;
	int i = 0;

	memset(&m, 0, sizeof(m));
	memset(&w, 0, sizeof(w));
	m.bridge = BRIDGE_Create(64);
	w.bridge = m.bridge;
	ASSERT_TRUE(NULL != m.bridge);
	uv_loop_init(&m.loop);
	ASSERT_EQ_INT(VPN_OK, BRIDGE_Attach(m.bridge, BRIDGE_SIDE_MAIN, &m.loop, main_handler, &m));
	/* queued before the worker attaches: delivered after attach */
	for (i = 0; 10 > i; ++i)
	{
		ASSERT_EQ_INT(VPN_OK, BRIDGE_Send(m.bridge, T_DATA, box(i), sizeof(int)));
	}
	pthread_create(&t, NULL, worker_thread, &w);
	/* the rest in a burst, so wakeups coalesce; the ring is smaller than the burst */
	for (; N_MESSAGES > i;)
	{
		int* p = box(i);

		if (VPN_OK == BRIDGE_Send(m.bridge, T_DATA, p, sizeof(int)))
		{
			++i;
		}
		else
		{
			free(p);
			uv_run(&m.loop, UV_RUN_NOWAIT);
			sched_yield();
		}
	}
	uv_run(&m.loop, UV_RUN_DEFAULT);
	pthread_join(t, NULL);
	ASSERT_EQ_INT(0, uv_loop_close(&m.loop));
	ASSERT_EQ_INT(N_MESSAGES, w.handled);
	ASSERT_EQ_INT(N_MESSAGES, m.handled);
	ASSERT_EQ_INT(0, w.bad);
	ASSERT_EQ_INT(0, m.bad);
	ASSERT_EQ_INT(VPN_ECLOSED, BRIDGE_Send(m.bridge, T_DATA, NULL, 0));
	ASSERT_EQ_INT(VPN_ECLOSED, BRIDGE_Post(m.bridge, T_DATA, NULL, 0));
	BRIDGE_Destroy(m.bridge);
}

static void count_handler(void* ctx, bridge_msg_t* msg)
{
	int* count = ctx;

	free(msg->payload);
	++*count;
}

TEST(coalesced_wakeups_drain_everything)
{
	bridge_t* b = BRIDGE_Create(1000);
	uv_loop_t loop;
	int count = 0;
	int i = 0;

	uv_loop_init(&loop);
	ASSERT_EQ_INT(VPN_OK, BRIDGE_Attach(b, BRIDGE_SIDE_MAIN, &loop, count_handler, &count));
	for (i = 0; 1000 > i; ++i)
	{
		ASSERT_EQ_INT(VPN_OK, BRIDGE_Post(b, T_DATA, box(i), sizeof(int)));
	}
	ASSERT_EQ_INT(VPN_EBUSY, BRIDGE_Post(b, T_DATA, NULL, 0));
	uv_run(&loop, UV_RUN_NOWAIT);
	ASSERT_EQ_INT(1000, count);
	BRIDGE_Detach(b, BRIDGE_SIDE_MAIN);
	uv_run(&loop, UV_RUN_DEFAULT);
	ASSERT_EQ_INT(0, uv_loop_close(&loop));
	BRIDGE_Destroy(b);
}

TEST(undelivered_payloads_freed_and_bad_args)
{
	bridge_t* b = BRIDGE_Create(4);
	uv_loop_t loop;
	int count = 0;

	ASSERT_TRUE(NULL == BRIDGE_Create(0));
	ASSERT_EQ_INT(VPN_OK, BRIDGE_Send(b, T_DATA, box(1), sizeof(int)));
	ASSERT_EQ_INT(VPN_OK, BRIDGE_Post(b, T_DATA, box(2), sizeof(int)));
	uv_loop_init(&loop);
	ASSERT_EQ_INT(VPN_EINVAL, BRIDGE_Attach(b, (bridge_side_t)5, &loop, count_handler, &count));
	ASSERT_EQ_INT(VPN_OK, BRIDGE_Attach(b, BRIDGE_SIDE_MAIN, &loop, count_handler, &count));
	ASSERT_EQ_INT(VPN_EINVAL, BRIDGE_Attach(b, BRIDGE_SIDE_MAIN, &loop, count_handler, &count));
	BRIDGE_Detach(b, BRIDGE_SIDE_MAIN);
	uv_run(&loop, UV_RUN_DEFAULT);
	ASSERT_EQ_INT(0, count);
	uv_loop_close(&loop);
	BRIDGE_Destroy(b); /* LeakSanitizer checks the two payloads are freed */
}
