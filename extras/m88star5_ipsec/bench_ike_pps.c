/* SPDX-License-Identifier: Apache-2.0
 * Bidirectional UDP/500 pps microbenchmark over ike-ring shared memory.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "../../src/plugins/ike_ring/ike_ring_shm.h"

typedef struct
{
  ike_ring_shm_t *shm;
  uint32_t qid;
  uint32_t peer_ip;
  uint32_t local_ip;
  double seconds;
  uint64_t rx;
  uint64_t tx;
} worker_arg_t;

static void *
worker_fn (void *arg)
{
  worker_arg_t *a = arg;
  ike_ring_pair_t *q = &a->shm->q[a->qid];
  uint8_t pkt[256];
  uint8_t rxbuf[IKE_RING_MAX_PKT];
  uint32_t src_ip, dst_ip, len;
  uint16_t src_port, dst_port;
  struct timespec t0, now;
  uint32_t w;

  memset (pkt, 0xa5, sizeof (pkt));
  clock_gettime (CLOCK_MONOTONIC, &t0);
  while (1)
    {
      clock_gettime (CLOCK_MONOTONIC, &now);
      double elapsed = (now.tv_sec - t0.tv_sec) +
		       (now.tv_nsec - t0.tv_nsec) / 1e9;
      if (elapsed >= a->seconds)
	break;
      if (ike_ring_enqueue (&q->tx, a->local_ip, a->peer_ip, 500, 500, pkt,
			    sizeof (pkt)) == 0)
	a->tx++;
      for (w = 0; w < a->shm->n_workers; w++)
	{
	  while (ike_ring_dequeue (&q->rx[w], &src_ip, &dst_ip, &src_port,
				   &dst_port, rxbuf, &len) == 0)
	    a->rx++;
	}
    }
  return 0;
}

int
main (int argc, char **argv)
{
  const char *local_base = "192.168.1.11";
  const char *peer_base = "192.168.1.21";
  int queues = 8;
  double seconds = 3.0;
  int fd, i;
  ike_ring_shm_t *shm;
  pthread_t th[IKE_RING_MAX_QUEUES];
  worker_arg_t args[IKE_RING_MAX_QUEUES];
  uint64_t rx = 0, tx = 0;
  uint32_t local_ip, peer_ip;

  for (i = 1; i < argc; i++)
    {
      if (!strcmp (argv[i], "--local") && i + 1 < argc)
	local_base = argv[++i];
      else if (!strcmp (argv[i], "--peer") && i + 1 < argc)
	peer_base = argv[++i];
      else if (!strcmp (argv[i], "--queues") && i + 1 < argc)
	queues = atoi (argv[++i]);
      else if (!strcmp (argv[i], "--seconds") && i + 1 < argc)
	seconds = atof (argv[++i]);
    }

  fd = shm_open (IKE_RING_SHM_NAME, O_RDWR, 0600);
  if (fd < 0)
    {
      perror ("shm_open");
      return 1;
    }
  shm = mmap (0, sizeof (*shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (shm == MAP_FAILED)
    {
      perror ("mmap");
      return 1;
    }
  if (shm->magic != IKE_RING_MAGIC || shm->version != IKE_RING_VERSION)
    {
      fprintf (stderr, "bad shm magic/version\n");
      return 1;
    }
  if (queues > (int) shm->n_queues)
    queues = shm->n_queues;

  local_ip = inet_addr (local_base);
  peer_ip = inet_addr (peer_base);
  for (i = 0; i < queues; i++)
    {
      args[i].shm = shm;
      args[i].qid = i;
      args[i].local_ip = htonl (ntohl (local_ip) + i);
      args[i].peer_ip = htonl (ntohl (peer_ip) + i);
      args[i].seconds = seconds;
      args[i].rx = args[i].tx = 0;
      pthread_create (&th[i], 0, worker_fn, &args[i]);
    }
  for (i = 0; i < queues; i++)
    {
      pthread_join (th[i], 0);
      rx += args[i].rx;
      tx += args[i].tx;
    }
  printf ("queues=%d sec=%.3f rx=%llu tx=%llu rx_pps=%.0f tx_pps=%.0f both_pps=%.0f\n",
	  queues, seconds, (unsigned long long) rx, (unsigned long long) tx,
	  rx / seconds, tx / seconds, (rx + tx) / seconds);
  return 0;
}
