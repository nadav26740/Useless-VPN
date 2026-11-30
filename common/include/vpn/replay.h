/**
 * @file replay.h
 * @brief ReplayWindow (prefix REPLAY_): a 2048-packet sliding window over 64-bit counters
 *        (SRD/docs/02-protocol.md §5, decision P7).
 *
 * Use REPLAY_Check before decrypting and REPLAY_Update only after the AEAD check succeeded.
 */
#ifndef VPN_REPLAY_H
#define VPN_REPLAY_H

#include <stdbool.h>
#include <stdint.h>

typedef struct replay_window replay_window_t;

/**
 * @brief Creates an empty window (no counter seen yet).
 * @return The window, or NULL when out of memory.
 */
replay_window_t* REPLAY_Create(void);

/** @brief Destroys a window. @param w Window; NULL is ignored. */
void REPLAY_Destroy(replay_window_t* w);

/** @brief Forgets every counter (used when a key is created). @param w Window. */
void REPLAY_Reset(replay_window_t* w);

/**
 * @brief Tells whether a counter is acceptable: newer than the highest seen, or inside the
 *        window and not seen yet. Does not change the window.
 * @param w Window.
 * @param counter Packet counter.
 * @return true when acceptable; false for a duplicate, a counter older than the window, or w NULL.
 */
bool REPLAY_Check(const replay_window_t* w, uint64_t counter);

/**
 * @brief Marks a counter as seen and slides the window forward if it is the new highest.
 *        Counters older than the window are ignored.
 * @param w Window.
 * @param counter Packet counter that passed REPLAY_Check and the AEAD check.
 */
void REPLAY_Update(replay_window_t* w, uint64_t counter);

#endif /* VPN_REPLAY_H */
