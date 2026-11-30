#include "vpn/replay.h"

#include "vpn/protocol.h"

#include <stdlib.h>
#include <string.h>

#define REPLAY_WORDS (VPN_REPLAY_WINDOW / 64)

struct replay_window
{
	bool any;
	uint64_t highest;
	uint64_t bits[REPLAY_WORDS];
};

/** @brief Reads the bit for a counter inside the window. */
static bool REPLAY_TestBit(const replay_window_t* w, uint64_t counter);
/** @brief Sets the bit for a counter. */
static void REPLAY_SetBit(replay_window_t* w, uint64_t counter);
/** @brief Clears the bit for a counter. */
static void REPLAY_ClearBit(replay_window_t* w, uint64_t counter);

static bool REPLAY_TestBit(const replay_window_t* w, uint64_t counter)
{
	uint64_t idx = counter % VPN_REPLAY_WINDOW;

	return 0 != (w->bits[idx / 64] & (UINT64_C(1) << (idx % 64)));
}

static void REPLAY_SetBit(replay_window_t* w, uint64_t counter)
{
	uint64_t idx = counter % VPN_REPLAY_WINDOW;

	w->bits[idx / 64] |= UINT64_C(1) << (idx % 64);
}

static void REPLAY_ClearBit(replay_window_t* w, uint64_t counter)
{
	uint64_t idx = counter % VPN_REPLAY_WINDOW;

	w->bits[idx / 64] &= ~(UINT64_C(1) << (idx % 64));
}

replay_window_t* REPLAY_Create(void)
{
	return calloc(1, sizeof(replay_window_t));
}

void REPLAY_Destroy(replay_window_t* w)
{
	free(w);
}

void REPLAY_Reset(replay_window_t* w)
{
	if (NULL != w)
	{
		memset(w, 0, sizeof(*w));
	}
}

bool REPLAY_Check(const replay_window_t* w, uint64_t counter)
{
	if (NULL == w)
	{
		return false;
	}
	if (!w->any || counter > w->highest)
	{
		return true;
	}
	if (w->highest - counter >= VPN_REPLAY_WINDOW)
	{
		return false;
	}
	return !REPLAY_TestBit(w, counter);
}

void REPLAY_Update(replay_window_t* w, uint64_t counter)
{
	if (NULL == w)
	{
		return;
	}
	if (!w->any)
	{
		w->any = true;
		w->highest = counter;
	}
	else if (counter > w->highest)
	{
		uint64_t diff = counter - w->highest;

		if (diff >= VPN_REPLAY_WINDOW)
		{
			memset(w->bits, 0, sizeof(w->bits));
		}
		else
		{
			uint64_t i = 0;

			for (i = 1; diff >= i; ++i)
			{
				REPLAY_ClearBit(w, w->highest + i);
			}
		}
		w->highest = counter;
	}
	else if (w->highest - counter >= VPN_REPLAY_WINDOW)
	{
		return;
	}
	REPLAY_SetBit(w, counter);
}
