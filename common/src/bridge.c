#include "vpn/bridge.h"

#include "vpn/error.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>

typedef enum
{
	BRIDGE_ST_NEW = 0,
	BRIDGE_ST_ATTACHED,
	BRIDGE_ST_DETACHED
} bridge_state_t;

typedef struct
{
	bridge_msg_t* msgs;
	size_t head;
	size_t count;
	bridge_state_t state;
	uv_async_t wakeup;
	bridge_handler_t handler;
	void* ctx;
	struct bridge* owner;
} bridge_ring_t;

struct bridge
{
	pthread_mutex_t lock;
	size_t capacity;
	bridge_ring_t rings[2]; /* indexed by the receiving side */
};

/** @brief Pushes a message into the ring of the receiving side. */
static int BRIDGE_Push(bridge_t* bridge, bridge_side_t to, uint32_t type, void* payload,
                       size_t len);
/** @brief uv_async callback: drains the ring of one side. */
static void BRIDGE_OnWakeup(uv_async_t* handle);
/** @brief Frees every payload still queued in a ring. */
static void BRIDGE_FreeRing(bridge_ring_t* ring, size_t capacity);

bridge_t* BRIDGE_Create(size_t capacity)
{
	bridge_t* bridge = NULL;
	int i = 0;

	if (0 == capacity)
	{
		return NULL;
	}
	bridge = calloc(1, sizeof(*bridge));
	if (NULL == bridge)
	{
		return NULL;
	}
	bridge->capacity = capacity;
	for (i = 0; 2 > i; ++i)
	{
		bridge->rings[i].msgs = calloc(capacity, sizeof(bridge_msg_t));
		bridge->rings[i].owner = bridge;
	}
	if (NULL == bridge->rings[0].msgs || NULL == bridge->rings[1].msgs ||
	    0 != pthread_mutex_init(&bridge->lock, NULL))
	{
		free(bridge->rings[0].msgs);
		free(bridge->rings[1].msgs);
		free(bridge);
		return NULL;
	}
	return bridge;
}

static void BRIDGE_FreeRing(bridge_ring_t* ring, size_t capacity)
{
	while (0 < ring->count)
	{
		free(ring->msgs[ring->head].payload);
		ring->head = (ring->head + 1) % capacity;
		--ring->count;
	}
	free(ring->msgs);
}

void BRIDGE_Destroy(bridge_t* bridge)
{
	if (NULL == bridge)
	{
		return;
	}
	BRIDGE_FreeRing(&bridge->rings[0], bridge->capacity);
	BRIDGE_FreeRing(&bridge->rings[1], bridge->capacity);
	pthread_mutex_destroy(&bridge->lock);
	free(bridge);
}

int BRIDGE_Attach(bridge_t* bridge, bridge_side_t side, uv_loop_t* loop, bridge_handler_t handler,
                  void* ctx)
{
	bridge_ring_t* ring = NULL;
	int rc = VPN_OK;

	if (NULL == bridge || NULL == loop || NULL == handler ||
	    (BRIDGE_SIDE_MAIN != side && BRIDGE_SIDE_WORKER != side))
	{
		return VPN_EINVAL;
	}
	ring = &bridge->rings[side];
	pthread_mutex_lock(&bridge->lock);
	if (BRIDGE_ST_NEW != ring->state)
	{
		rc = VPN_EINVAL;
	}
	else if (0 != uv_async_init(loop, &ring->wakeup, BRIDGE_OnWakeup))
	{
		rc = VPN_EIO;
	}
	else
	{
		ring->wakeup.data = ring;
		ring->handler = handler;
		ring->ctx = ctx;
		ring->state = BRIDGE_ST_ATTACHED;
		if (0 < ring->count)
		{
			uv_async_send(&ring->wakeup);
		}
	}
	pthread_mutex_unlock(&bridge->lock);
	return rc;
}

void BRIDGE_Detach(bridge_t* bridge, bridge_side_t side)
{
	bridge_ring_t* ring = NULL;
	bool close_handle = false;

	if (NULL == bridge || (BRIDGE_SIDE_MAIN != side && BRIDGE_SIDE_WORKER != side))
	{
		return;
	}
	ring = &bridge->rings[side];
	pthread_mutex_lock(&bridge->lock);
	close_handle = BRIDGE_ST_ATTACHED == ring->state;
	ring->state = BRIDGE_ST_DETACHED;
	pthread_mutex_unlock(&bridge->lock);
	if (close_handle)
	{
		uv_close((uv_handle_t*)&ring->wakeup, NULL);
	}
}

static int BRIDGE_Push(bridge_t* bridge, bridge_side_t to, uint32_t type, void* payload,
                       size_t len)
{
	bridge_ring_t* ring = NULL;
	int rc = VPN_OK;

	if (NULL == bridge)
	{
		return VPN_EINVAL;
	}
	ring = &bridge->rings[to];
	pthread_mutex_lock(&bridge->lock);
	if (BRIDGE_ST_DETACHED == ring->state)
	{
		rc = VPN_ECLOSED;
	}
	else if (bridge->capacity == ring->count)
	{
		rc = VPN_EBUSY;
	}
	else
	{
		bridge_msg_t* slot = &ring->msgs[(ring->head + ring->count) % bridge->capacity];

		slot->type = type;
		slot->payload = payload;
		slot->len = len;
		++ring->count;
		if (BRIDGE_ST_ATTACHED == ring->state)
		{
			/* Under the lock, so Detach can't close the handle in between. */
			uv_async_send(&ring->wakeup);
		}
	}
	pthread_mutex_unlock(&bridge->lock);
	return rc;
}

int BRIDGE_Send(bridge_t* bridge, uint32_t type, void* payload, size_t len)
{
	return BRIDGE_Push(bridge, BRIDGE_SIDE_WORKER, type, payload, len);
}

int BRIDGE_Post(bridge_t* bridge, uint32_t type, void* payload, size_t len)
{
	return BRIDGE_Push(bridge, BRIDGE_SIDE_MAIN, type, payload, len);
}

static void BRIDGE_OnWakeup(uv_async_t* handle)
{
	bridge_ring_t* ring = handle->data;
	bridge_t* bridge = ring->owner;

	for (;;)
	{
		bridge_msg_t msg;

		pthread_mutex_lock(&bridge->lock);
		if (BRIDGE_ST_ATTACHED != ring->state || 0 == ring->count)
		{
			pthread_mutex_unlock(&bridge->lock);
			return;
		}
		msg = ring->msgs[ring->head];
		ring->head = (ring->head + 1) % bridge->capacity;
		--ring->count;
		pthread_mutex_unlock(&bridge->lock);
		ring->handler(ring->ctx, &msg);
	}
}
