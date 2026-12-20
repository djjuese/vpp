/* SPDX-License-Identifier: Apache-2.0
 * Shared-memory IKE packet rings between VPP and userspace.
 * Layout is ABI for the VPP plugin, the pps microbenchmark, and charon.
 */
#ifndef included_ike_ring_shm_h
#define included_ike_ring_shm_h

#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#define IKE_RING_SHM_NAME "/ike-ring"
#define IKE_RING_MAGIC 0x494b4552u
#define IKE_RING_VERSION 3u
#define IKE_RING_MAX_QUEUES 16
#define IKE_RING_MAX_WORKERS 8
#define IKE_RING_SLOTS 1024
#define IKE_RING_SLOT_MASK (IKE_RING_SLOTS - 1)
#define IKE_RING_MAX_PKT 2048

typedef struct
{
  _Atomic uint32_t seq;
  uint32_t len;
  uint32_t src_ip; /* network order */
  uint32_t dst_ip; /* network order */
  uint16_t src_port; /* host order */
  uint16_t dst_port; /* host order */
  uint8_t data[IKE_RING_MAX_PKT];
} ike_ring_slot_t;

typedef struct
{
  _Atomic uint32_t head; /* producer */
  uint8_t pad0[60];
  _Atomic uint32_t tail; /* consumer */
  uint8_t pad1[60];
  ike_ring_slot_t slots[IKE_RING_SLOTS];
} ike_ring_queue_t;

typedef struct
{
  ike_ring_queue_t rx[IKE_RING_MAX_WORKERS]; /* VPP worker -> app */
  ike_ring_queue_t tx; /* app -> VPP */
  uint32_t local_ip; /* network order, 0 = unused */
  uint8_t pad[60];
} ike_ring_pair_t;

typedef struct
{
  uint32_t magic;
  uint32_t version;
  uint32_t n_queues;
  uint32_t n_workers;
  uint32_t enabled;
  uint32_t sw_if_index;
  uint8_t local_mac[8];
  uint8_t peer_mac[8];
  ike_ring_pair_t q[IKE_RING_MAX_QUEUES];
} ike_ring_shm_t;

static inline void
ike_ring_queue_init (ike_ring_queue_t *q)
{
  uint32_t i;
  atomic_store_explicit (&q->head, 0, memory_order_relaxed);
  atomic_store_explicit (&q->tail, 0, memory_order_relaxed);
  for (i = 0; i < IKE_RING_SLOTS; i++)
    atomic_store_explicit (&q->slots[i].seq, i, memory_order_relaxed);
}

static inline int
ike_ring_enqueue (ike_ring_queue_t *q, uint32_t src_ip, uint32_t dst_ip,
		  uint16_t src_port, uint16_t dst_port, const void *data,
		  uint32_t len)
{
  uint32_t head, tail;
  ike_ring_slot_t *s;
  if (len == 0 || len > IKE_RING_MAX_PKT)
    return -1;
  /* Multi-producer: charon worker threads share one TX queue per shard. */
  for (;;)
    {
      head = atomic_load_explicit (&q->head, memory_order_relaxed);
      tail = atomic_load_explicit (&q->tail, memory_order_acquire);
      if (head - tail >= IKE_RING_SLOTS)
	return -1;
      if (atomic_compare_exchange_weak_explicit (&q->head, &head, head + 1,
						 memory_order_acq_rel,
						 memory_order_relaxed))
	break;
    }
  s = &q->slots[head & IKE_RING_SLOT_MASK];
  s->len = len;
  s->src_ip = src_ip;
  s->dst_ip = dst_ip;
  s->src_port = src_port;
  s->dst_port = dst_port;
  memcpy (s->data, data, len);
  atomic_store_explicit (&s->seq, head + 1, memory_order_release);
  return 0;
}

static inline uint32_t
ike_ring_pending (ike_ring_queue_t *q)
{
  uint32_t head = atomic_load_explicit (&q->head, memory_order_acquire);
  uint32_t tail = atomic_load_explicit (&q->tail, memory_order_acquire);
  return head - tail;
}

static inline int
ike_ring_dequeue (ike_ring_queue_t *q, uint32_t *src_ip, uint32_t *dst_ip,
		  uint16_t *src_port, uint16_t *dst_port, void *data,
		  uint32_t *len)
{
  uint32_t tail, seq;
  ike_ring_slot_t *s;
  tail = atomic_load_explicit (&q->tail, memory_order_relaxed);
  s = &q->slots[tail & IKE_RING_SLOT_MASK];
  seq = atomic_load_explicit (&s->seq, memory_order_acquire);
  if (seq != tail + 1)
    return -1;
  uint32_t size = s->len;
  if (!size || size > IKE_RING_MAX_PKT)
    {
      atomic_store_explicit (&s->seq, tail + IKE_RING_SLOTS, memory_order_release);
      atomic_store_explicit (&q->tail, tail + 1, memory_order_release);
      return -1;
    }
  *len = size;
  *src_ip = s->src_ip;
  *dst_ip = s->dst_ip;
  *src_port = s->src_port;
  *dst_port = s->dst_port;
  memcpy (data, s->data, size);
  atomic_store_explicit (&s->seq, tail + IKE_RING_SLOTS, memory_order_release);
  atomic_store_explicit (&q->tail, tail + 1, memory_order_release);
  return 0;
}

#endif /* included_ike_ring_shm_h */
