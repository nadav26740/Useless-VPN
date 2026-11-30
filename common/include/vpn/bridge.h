/**
 * @file bridge.h
 * @brief Bridge (prefix BRIDGE_): the generic thread bridge shared by client and server
 *        (UML ThreadBridge / ServerBridge, SRD/docs/03-client-architecture.md §2, decision S17).
 *
 * Two message rings protected by one mutex: main -> worker (BRIDGE_Send) and worker -> main
 * (BRIDGE_Post). Each side attaches its own uv_loop_t from its own thread; the bridge then wakes
 * that loop with a uv_async_t. Because uv_async_send calls coalesce, the handler side drains the
 * whole ring on every wakeup. Messages are delivered in order, one handler call per message.
 *
 * A message is {type, payload, len}. The payload is heap memory (malloc) whose ownership moves
 * with the message: the handler must free() it. Programs define their own type values.
 *
 * Lifetime: Create -> each side Attach (on its thread) -> ... -> each side Detach (on its thread,
 * then let that loop run so the async handle closes) -> Destroy (frees undelivered payloads).
 */
#ifndef VPN_BRIDGE_H
#define VPN_BRIDGE_H

#include <stddef.h>
#include <stdint.h>
#include <uv.h>

#define BRIDGE_DEFAULT_CAPACITY 256

typedef enum
{
	BRIDGE_SIDE_MAIN = 0,
	BRIDGE_SIDE_WORKER = 1
} bridge_side_t;

typedef struct
{
	uint32_t type;
	void* payload; /**< malloc'd, owned by whoever holds the message; may be NULL. */
	size_t len;
} bridge_msg_t;

/** Called on the receiving side's loop thread, once per message. Must free(msg->payload). */
typedef void (*bridge_handler_t)(void* ctx, bridge_msg_t* msg);

typedef struct bridge bridge_t;

/**
 * @brief Creates a bridge with two rings of capacity messages each.
 * @param capacity Ring size (>= 1).
 * @return The bridge, or NULL on a zero capacity, out of memory or a mutex failure.
 */
bridge_t* BRIDGE_Create(size_t capacity);

/**
 * @brief Destroys a bridge and frees the payloads of undelivered messages. Both sides must be
 *        detached (or never attached) and their loops must have run the close callbacks.
 * @param bridge Bridge; NULL is ignored.
 */
void BRIDGE_Destroy(bridge_t* bridge);

/**
 * @brief Attaches one side to its loop. Call on the thread that runs that loop. Messages queued
 *        before attaching are delivered right after.
 * @param bridge Bridge.
 * @param side BRIDGE_SIDE_MAIN or BRIDGE_SIDE_WORKER.
 * @param loop The side's loop.
 * @param handler Message handler.
 * @param ctx Handler context.
 * @return VPN_OK; VPN_EINVAL for NULL arguments, a bad side, or a side already attached or
 *         detached; VPN_EIO when uv_async_init fails.
 */
int BRIDGE_Attach(bridge_t* bridge, bridge_side_t side, uv_loop_t* loop, bridge_handler_t handler,
                  void* ctx);

/**
 * @brief Detaches one side: no more handler calls, later messages to it are refused, and its async
 *        handle is closed (the loop must run once more to finish closing). Call on that side's
 *        thread; may be called from inside its handler.
 * @param bridge Bridge.
 * @param side Side to detach.
 */
void BRIDGE_Detach(bridge_t* bridge, bridge_side_t side);

/**
 * @brief Queues a message from main to the worker and wakes the worker loop.
 * @param bridge Bridge.
 * @param type Message type.
 * @param payload malloc'd payload (may be NULL); ownership moves to the bridge on VPN_OK only.
 * @param len Payload length.
 * @return VPN_OK; VPN_EINVAL for NULL bridge; VPN_EBUSY when the ring is full; VPN_ECLOSED when
 *         the worker side has detached.
 */
int BRIDGE_Send(bridge_t* bridge, uint32_t type, void* payload, size_t len);

/**
 * @brief Queues a message from the worker to main and wakes the main loop.
 * @param bridge Bridge.
 * @param type Message type.
 * @param payload malloc'd payload (may be NULL); ownership moves to the bridge on VPN_OK only.
 * @param len Payload length.
 * @return As BRIDGE_Send, for the main side.
 */
int BRIDGE_Post(bridge_t* bridge, uint32_t type, void* payload, size_t len);

#endif /* VPN_BRIDGE_H */
