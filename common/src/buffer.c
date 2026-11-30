#include "vpn/buffer.h"

#include "vpn/error.h"

#include <stdlib.h>

struct buffer_pool
{
	packet_buffer_t* buffers;
	uint8_t* storage;
	size_t count;
	size_t buf_size;
	size_t headroom;
	size_t available;
	packet_buffer_t* free_list;
};

int BUF_Init(packet_buffer_t* buf, uint8_t* mem, size_t cap, size_t headroom)
{
	if (NULL == buf || NULL == mem || headroom > cap)
	{
		return VPN_EINVAL;
	}
	buf->base = mem;
	buf->cap = cap;
	buf->off = headroom;
	buf->len = 0;
	buf->next = NULL;
	buf->in_pool = false;
	return VPN_OK;
}

uint8_t* BUF_Data(const packet_buffer_t* buf)
{
	return buf->base + buf->off;
}

size_t BUF_Headroom(const packet_buffer_t* buf)
{
	return buf->off;
}

size_t BUF_Tailroom(const packet_buffer_t* buf)
{
	return buf->cap - buf->off - buf->len;
}

uint8_t* BUF_Push(packet_buffer_t* buf, size_t n)
{
	if (n > buf->off)
	{
		return NULL;
	}
	buf->off -= n;
	buf->len += n;
	return buf->base + buf->off;
}

uint8_t* BUF_Pull(packet_buffer_t* buf, size_t n)
{
	if (n > buf->len)
	{
		return NULL;
	}
	buf->off += n;
	buf->len -= n;
	return buf->base + buf->off;
}

uint8_t* BUF_Put(packet_buffer_t* buf, size_t n)
{
	uint8_t* tail = NULL;

	if (n > BUF_Tailroom(buf))
	{
		return NULL;
	}
	tail = buf->base + buf->off + buf->len;
	buf->len += n;
	return tail;
}

int BUF_Trim(packet_buffer_t* buf, size_t len)
{
	if (len > buf->len)
	{
		return VPN_EINVAL;
	}
	buf->len = len;
	return VPN_OK;
}

void BUF_Reset(packet_buffer_t* buf, size_t headroom)
{
	buf->off = (headroom > buf->cap) ? buf->cap : headroom;
	buf->len = 0;
}

buffer_pool_t* BUF_CreatePool(size_t count, size_t buf_size, size_t headroom)
{
	buffer_pool_t* pool = NULL;
	size_t i = 0;

	if (0 == count || headroom >= buf_size || SIZE_MAX / buf_size < count)
	{
		return NULL;
	}
	pool = calloc(1, sizeof(*pool));
	if (NULL == pool)
	{
		return NULL;
	}
	pool->buffers = calloc(count, sizeof(*pool->buffers));
	pool->storage = malloc(count * buf_size);
	if (NULL == pool->buffers || NULL == pool->storage)
	{
		free(pool->buffers);
		free(pool->storage);
		free(pool);
		return NULL;
	}
	pool->count = count;
	pool->buf_size = buf_size;
	pool->headroom = headroom;
	for (i = count; 0 < i; --i)
	{
		packet_buffer_t* buf = &pool->buffers[i - 1];

		(void)BUF_Init(buf, pool->storage + (i - 1) * buf_size, buf_size, headroom);
		buf->in_pool = true;
		buf->next = pool->free_list;
		pool->free_list = buf;
	}
	pool->available = count;
	return pool;
}

void BUF_DestroyPool(buffer_pool_t* pool)
{
	if (NULL == pool)
	{
		return;
	}
	free(pool->buffers);
	free(pool->storage);
	free(pool);
}

packet_buffer_t* BUF_Acquire(buffer_pool_t* pool)
{
	packet_buffer_t* buf = NULL;

	if (NULL == pool || NULL == pool->free_list)
	{
		return NULL;
	}
	buf = pool->free_list;
	pool->free_list = buf->next;
	--pool->available;
	buf->next = NULL;
	buf->in_pool = false;
	BUF_Reset(buf, pool->headroom);
	return buf;
}

void BUF_Release(buffer_pool_t* pool, packet_buffer_t* buf)
{
	if (NULL == pool || NULL == buf || buf->in_pool)
	{
		return;
	}
	if (buf < pool->buffers || buf >= pool->buffers + pool->count)
	{
		return;
	}
	buf->in_pool = true;
	buf->next = pool->free_list;
	pool->free_list = buf;
	++pool->available;
}

size_t BUF_Available(const buffer_pool_t* pool)
{
	return (NULL == pool) ? 0 : pool->available;
}

size_t BUF_BufferSize(const buffer_pool_t* pool)
{
	return (NULL == pool) ? 0 : pool->buf_size;
}
