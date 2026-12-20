/* SPDX-License-Identifier: Apache-2.0
 * Steer UDP/500 into per-queue shared-memory rings, bypassing linux-cp TAP.
 */
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/udp/udp_local.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/format.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/packet.h>
#include <vnet/interface_funcs.h>

#include <ike_ring/ike_ring_shm.h>

typedef struct
{
  u8 enabled;
  u32 sw_if_index;
  u32 n_queues;
  u32 n_workers;
  u32 tx_thread;
  u32 tx_cursor;
  u32 output_node;
  int shm_fd;
  ike_ring_shm_t *shm;
  struct
  {
    CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
    u64 ok, drop;
    u64 q_ok[IKE_RING_MAX_QUEUES], q_drop[IKE_RING_MAX_QUEUES];
  } rx[IKE_RING_MAX_WORKERS];
  u64 tx_ok;
  u64 tx_drop;
  u64 q_tx_ok[IKE_RING_MAX_QUEUES];
} ike_ring_main_t;

static ike_ring_main_t ike_ring_main;

enum
{
  IKE_RING_NEXT_DROP,
  IKE_RING_N_NEXT,
};

static_always_inline int
ike_ring_queue_for_ip (ike_ring_main_t *im, u32 ip)
{
  u32 i;
  if (!im->shm)
    return -1;
  for (i = 0; i < im->n_queues; i++)
    if (im->shm->q[i].local_ip == ip)
      return (int) i;
  return -1;
}

static uword
ike_ring_rx_node_fn (vlib_main_t *vm, vlib_node_runtime_t *node,
		     vlib_frame_t *frame)
{
  ike_ring_main_t *im = &ike_ring_main;
  u32 n_left = frame->n_vectors;
  u32 *from = vlib_frame_vector_args (frame);
  u32 thread = vm->thread_index;
  u32 i;

  if (PREDICT_FALSE (thread >= IKE_RING_MAX_WORKERS))
    {
      vlib_buffer_free (vm, from, n_left);
      return n_left;
    }

  for (i = 0; i < n_left; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      udp_header_t *udp;
      ip4_header_t *ip4;
      u8 *payload;
      u32 plen;
      int qid;

      if (PREDICT_FALSE (!im->enabled || !im->shm))
	{
	  im->rx[thread].drop++;
	  continue;
	}

      /* udp_local advances current to the UDP payload before dispatch. */
      payload = vlib_buffer_get_current (b);
      udp = (udp_header_t *) payload - 1;
      ip4 = (ip4_header_t *) udp - 1;
      plen = b->current_length;
      qid = ike_ring_queue_for_ip (im, ip4->dst_address.as_u32);
      if (qid < 0 || plen > IKE_RING_MAX_PKT || (b->flags & VLIB_BUFFER_NEXT_PRESENT) ||
          ip4->ip_version_and_header_length != 0x45 ||
          clib_net_to_host_u16 (udp->length) != plen + sizeof (*udp))
	{
	  im->rx[thread].drop++;
	  if (qid >= 0)
	    im->rx[thread].q_drop[qid]++;
	  continue;
	}

      if (ike_ring_enqueue (&im->shm->q[qid].rx[thread],
			    ip4->src_address.as_u32, ip4->dst_address.as_u32,
			    clib_net_to_host_u16 (udp->src_port),
			    clib_net_to_host_u16 (udp->dst_port), payload,
			    plen) != 0)
	{
	  im->rx[thread].drop++;
	  im->rx[thread].q_drop[qid]++;
	}
      else
	{
	  im->rx[thread].ok++;
	  im->rx[thread].q_ok[qid]++;
	}
    }

  vlib_buffer_free (vm, from, n_left);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (ike_ring_rx_node) = {
  .function = ike_ring_rx_node_fn,
  .name = "ike-ring-rx",
  .vector_size = sizeof (u32),
  .n_next_nodes = IKE_RING_N_NEXT,
  .next_nodes = {
    [IKE_RING_NEXT_DROP] = "error-drop",
  },
};

static uword
ike_ring_tx_node_fn (vlib_main_t *vm, vlib_node_runtime_t *node,
		     vlib_frame_t *frame)
{
  ike_ring_main_t *im = &ike_ring_main;
  u32 bufs[VLIB_FRAME_SIZE];
  u32 n_alloc, n_tx = 0;
  u32 qid, n, bi;
  u8 payload[IKE_RING_MAX_PKT];

  if (!im->enabled || !im->shm || vm->thread_index != im->tx_thread)
    return 0;
  if (im->sw_if_index == ~0)
    return 0;

  n_alloc = 0;
  for (qid = 0; qid < im->n_queues; qid++)
    n_alloc += ike_ring_pending (&im->shm->q[qid].tx);
  if (n_alloc == 0)
    return 0;
  if (n_alloc > VLIB_FRAME_SIZE)
    n_alloc = VLIB_FRAME_SIZE;
  n_alloc = vlib_buffer_alloc (vm, bufs, n_alloc);
  if (n_alloc == 0)
    return 0;

  /* Round-robin so a busy queue cannot monopolize the TX frame. */
  qid = im->tx_cursor;
  n = 0;
  while (n_tx < n_alloc && n < im->n_queues)
    {
      u32 src_ip, dst_ip, plen;
      u16 src_port, dst_port;
      vlib_buffer_t *b;
      ethernet_header_t *eth;
      ip4_header_t *ip4;
      udp_header_t *udp;
      u32 pkt_len;

      if (ike_ring_dequeue (&im->shm->q[qid].tx, &src_ip, &dst_ip, &src_port,
			    &dst_port, payload, &plen) != 0)
	{
	  qid = (qid + 1) % im->n_queues;
	  n++;
	  continue;
	}
      if (PREDICT_FALSE (plen + sizeof (*eth) + sizeof (*ip4) + sizeof (*udp) >
                         vlib_buffer_get_default_data_size (vm)))
        {
          im->tx_drop++;
          qid = (qid + 1) % im->n_queues;
          n++;
          continue;
        }
      n = 0;
      bi = bufs[n_tx];
      b = vlib_get_buffer (vm, bi);
      b->current_data = 0;
      b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
      pkt_len = sizeof (*eth) + sizeof (*ip4) + sizeof (*udp) + plen;
      b->current_length = pkt_len;

      eth = vlib_buffer_get_current (b);
      clib_memcpy_fast (eth->dst_address, im->shm->peer_mac, 6);
      clib_memcpy_fast (eth->src_address, im->shm->local_mac, 6);
      eth->type = clib_host_to_net_u16 (ETHERNET_TYPE_IP4);

      ip4 = (ip4_header_t *) (eth + 1);
      clib_memset (ip4, 0, sizeof (*ip4));
      ip4->ip_version_and_header_length = 0x45;
      ip4->ttl = 64;
      ip4->protocol = IP_PROTOCOL_UDP;
      ip4->length =
	clib_host_to_net_u16 (sizeof (*ip4) + sizeof (*udp) + plen);
      ip4->src_address.as_u32 = src_ip;
      ip4->dst_address.as_u32 = dst_ip;
      ip4->checksum = ip4_header_checksum (ip4);

      udp = (udp_header_t *) (ip4 + 1);
      udp->src_port = clib_host_to_net_u16 (src_port);
      udp->dst_port = clib_host_to_net_u16 (dst_port);
      udp->length = clib_host_to_net_u16 (sizeof (*udp) + plen);
      udp->checksum = 0;
      clib_memcpy_fast (udp + 1, payload, plen);

      vnet_buffer (b)->sw_if_index[VLIB_TX] = im->sw_if_index;
      n_tx++;
      im->tx_ok++;
      im->q_tx_ok[qid]++;
      qid = (qid + 1) % im->n_queues;
    }

  im->tx_cursor = qid;
  if (n_tx)
    {
      vlib_frame_t *f = vlib_get_frame_to_node (vm, im->output_node);
      u32 *to = vlib_frame_vector_args (f);
      clib_memcpy_fast (to, bufs, n_tx * sizeof (u32));
      f->n_vectors = n_tx;
      vlib_put_frame_to_node (vm, im->output_node, f);
    }
  if (n_alloc > n_tx)
    vlib_buffer_free (vm, bufs + n_tx, n_alloc - n_tx);
  return n_tx;
}

VLIB_REGISTER_NODE (ike_ring_tx_node) = {
  .function = ike_ring_tx_node_fn,
  .name = "ike-ring-tx",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
  .vector_size = sizeof (u32),
};

static clib_error_t *
ike_ring_shm_map (ike_ring_main_t *im)
{
  ike_ring_shm_t *shm;
  u32 q, w;
  int fd;

  if (im->shm)
    return 0;


  shm_unlink (IKE_RING_SHM_NAME);
  fd = shm_open (IKE_RING_SHM_NAME, O_CREAT | O_EXCL | O_RDWR, 0600);
  if (fd < 0)
    return clib_error_return_unix (0, "shm_open");
  if (ftruncate (fd, sizeof (ike_ring_shm_t)) != 0)
    {
      close (fd);
      return clib_error_return_unix (0, "ftruncate");
    }
  shm = mmap (0, sizeof (ike_ring_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED,
	      fd, 0);
  if (shm == MAP_FAILED)
    {
      close (fd);
      return clib_error_return_unix (0, "mmap");
    }
  clib_memset (shm, 0, sizeof (*shm));
  shm->magic = IKE_RING_MAGIC;
  shm->version = IKE_RING_VERSION;
  shm->n_queues = im->n_queues;
  shm->n_workers = im->n_workers;
  shm->sw_if_index = im->sw_if_index;
  for (q = 0; q < IKE_RING_MAX_QUEUES; q++)
    {
      shm->q[q].local_ip = 0;
      ike_ring_queue_init (&shm->q[q].tx);
      for (w = 0; w < IKE_RING_MAX_WORKERS; w++)
	ike_ring_queue_init (&shm->q[q].rx[w]);
    }
  im->shm_fd = fd;
  im->shm = shm;
  return 0;
}

static clib_error_t *
ike_ring_create_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  ike_ring_main_t *im = &ike_ring_main;
  u32 queues = 8;
  clib_error_t *err;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "queues %u", &queues))
	;
      else
	return clib_error_return (0, "unknown input `%U'", format_unformat_error,
				  input);
    }
  if (queues < 1 || queues > IKE_RING_MAX_QUEUES)
    return clib_error_return (0, "queues must be 1..%u", IKE_RING_MAX_QUEUES);
  if (vlib_get_n_threads () > IKE_RING_MAX_WORKERS)
    return clib_error_return (0, "too many VPP threads for ike-ring");
  im->n_queues = queues;
  im->n_workers = clib_min (vlib_get_n_threads (), IKE_RING_MAX_WORKERS);
  err = ike_ring_shm_map (im);
  if (err)
    return err;
  im->shm->n_queues = queues;
  im->shm->n_workers = im->n_workers;
  {
    u32 q, w;
    for (q = 0; q < IKE_RING_MAX_QUEUES; q++)
      {
	ike_ring_queue_init (&im->shm->q[q].tx);
	for (w = 0; w < IKE_RING_MAX_WORKERS; w++)
	  ike_ring_queue_init (&im->shm->q[q].rx[w]);
      }
  }
  im->tx_ok = im->tx_drop = im->tx_cursor = 0;
  clib_memset (im->rx, 0, sizeof (im->rx));
  clib_memset (im->q_tx_ok, 0, sizeof (im->q_tx_ok));
  return 0;
}

VLIB_CLI_COMMAND (ike_ring_create_command, static) = {
  .path = "ike-ring create",
  .short_help = "ike-ring create queues <n>",
  .function = ike_ring_create_command_fn,
};

static clib_error_t *
ike_ring_if_command_fn (vlib_main_t *vm, unformat_input_t *input,
			vlib_cli_command_t *cmd)
{
  ike_ring_main_t *im = &ike_ring_main;
  vnet_main_t *vnm = vnet_get_main ();
  u32 sw_if_index = ~0;
  const u8 *hw;

  if (!unformat (input, "%U", unformat_vnet_sw_interface, vnm, &sw_if_index))
    return clib_error_return (0, "expected interface");
  im->sw_if_index = sw_if_index;
  hw = vnet_sw_interface_get_hw_address (vnm, sw_if_index);
  if (im->shm)
    {
      im->shm->sw_if_index = sw_if_index;
      clib_memcpy_fast (im->shm->local_mac, hw, 6);
    }
  return 0;
}

VLIB_CLI_COMMAND (ike_ring_if_command, static) = {
  .path = "ike-ring set interface",
  .short_help = "ike-ring set interface <iface>",
  .function = ike_ring_if_command_fn,
};

static clib_error_t *
ike_ring_queue_command_fn (vlib_main_t *vm, unformat_input_t *input,
			   vlib_cli_command_t *cmd)
{
  ike_ring_main_t *im = &ike_ring_main;
  u32 qid = ~0;
  ip4_address_t ip;

  if (!im->shm)
    return clib_error_return (0, "create rings first");
  if (!unformat (input, "%u local %U", &qid, unformat_ip4_address, &ip))
    return clib_error_return (0, "expected <qid> local <ip4>");
  if (qid >= im->n_queues)
    return clib_error_return (0, "queue id out of range");
  im->shm->q[qid].local_ip = ip.as_u32;
  return 0;
}

VLIB_CLI_COMMAND (ike_ring_queue_command, static) = {
  .path = "ike-ring set queue",
  .short_help = "ike-ring set queue <id> local <ip4>",
  .function = ike_ring_queue_command_fn,
};

static clib_error_t *
ike_ring_mac_command_fn (vlib_main_t *vm, unformat_input_t *input,
			 vlib_cli_command_t *cmd)
{
  ike_ring_main_t *im = &ike_ring_main;
  u8 mac[6];
  if (!im->shm)
    return clib_error_return (0, "create rings first");
  if (!unformat (input, "%U", unformat_ethernet_address, mac))
    return clib_error_return (0, "expected mac");
  clib_memcpy_fast (im->shm->peer_mac, mac, 6);
  return 0;
}

VLIB_CLI_COMMAND (ike_ring_mac_command, static) = {
  .path = "ike-ring set peer-mac",
  .short_help = "ike-ring set peer-mac <mac>",
  .function = ike_ring_mac_command_fn,
};

static clib_error_t *
ike_ring_enable_command_fn (vlib_main_t *vm, unformat_input_t *input,
			    vlib_cli_command_t *cmd)
{
  ike_ring_main_t *im = &ike_ring_main;
  u8 enable = 1;
  vlib_node_t *n;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "disable"))
	enable = 0;
      else
	return clib_error_return (0, "unknown input");
    }
  if (enable)
    {
      if (!im->shm)
	return clib_error_return (0, "create rings first");
      if (im->enabled)
        return 0;
      if (im->sw_if_index == ~0 || !memcmp (im->shm->peer_mac, (u8[6]){0}, 6))
        return clib_error_return (0, "set interface and peer-mac first");
      /* One consumer owns every TX ring. Keep the main loop available for
       * SA programming and CLI while a worker services the transmit node. */
      im->tx_thread = vlib_num_workers () ? 1 : 0;
      im->output_node = vlib_get_node_by_name (vm, (u8 *) "interface-output")->index;
      udp_register_dst_port (vm, UDP_DST_PORT_ikev2, ike_ring_rx_node.index, 1);
      n = vlib_get_node_by_name (vm, (u8 *) "ike-ring-tx");
      vlib_node_set_state (vlib_get_main_by_index (im->tx_thread), n->index, VLIB_NODE_STATE_POLLING);
      im->enabled = 1;
      im->shm->enabled = 1;
    }
  else
    {
      udp_unregister_dst_port (vm, UDP_DST_PORT_ikev2, 1);
      n = vlib_get_node_by_name (vm, (u8 *) "ike-ring-tx");
      vlib_node_set_state (vlib_get_main_by_index (im->tx_thread), n->index, VLIB_NODE_STATE_DISABLED);
      im->enabled = 0;
      if (im->shm)
	im->shm->enabled = 0;
    }
  return 0;
}

VLIB_CLI_COMMAND (ike_ring_enable_command, static) = {
  .path = "ike-ring enable",
  .short_help = "ike-ring enable [disable]",
  .function = ike_ring_enable_command_fn,
};

static clib_error_t *
ike_ring_show_command_fn (vlib_main_t *vm, unformat_input_t *input,
			  vlib_cli_command_t *cmd)
{
  ike_ring_main_t *im = &ike_ring_main;
  u64 rx_ok = 0, rx_drop = 0;
  for (u32 w = 0; w < im->n_workers; w++)
    {
      rx_ok += im->rx[w].ok;
      rx_drop += im->rx[w].drop;
    }
  vlib_cli_output (vm,
                   "ike-ring enabled %u queues %u workers %u sw_if %u "
		   "rx_ok %llu rx_drop %llu tx_ok %llu tx_drop %llu",
		   im->enabled, im->n_queues, im->n_workers, im->sw_if_index,
		   rx_ok, rx_drop, im->tx_ok, im->tx_drop);
  if (im->shm)
    {
      u32 qid;
      vlib_cli_output (vm, "  local-mac %U peer-mac %U",
		       format_ethernet_address, im->shm->local_mac,
		       format_ethernet_address, im->shm->peer_mac);
      for (qid = 0; qid < im->n_queues; qid++)
	{
	  u32 w, rx_pend = 0;
          u64 ok = 0, drop = 0;
	  for (w = 0; w < im->n_workers; w++)
	    {
              rx_pend += ike_ring_pending (&im->shm->q[qid].rx[w]);
              ok += im->rx[w].q_ok[qid];
              drop += im->rx[w].q_drop[qid];
            }
	  vlib_cli_output (vm,
			   "  q%u local %U rx_ok %llu rx_drop %llu tx_ok %llu "
			   "rx_pend %u tx_pend %u",
			   qid, format_ip4_address, &im->shm->q[qid].local_ip,
			   ok, drop,
			   im->q_tx_ok[qid], rx_pend,
			   ike_ring_pending (&im->shm->q[qid].tx));
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (ike_ring_show_command, static) = {
  .path = "show ike-ring",
  .short_help = "show ike-ring",
  .function = ike_ring_show_command_fn,
};

static clib_error_t *
ike_ring_init (vlib_main_t *vm)
{
  ike_ring_main_t *im = &ike_ring_main;
  im->sw_if_index = ~0;
  im->n_queues = 8;
  im->n_workers = clib_min (vlib_get_n_threads (), IKE_RING_MAX_WORKERS);
  im->tx_thread = 0;
  im->shm_fd = -1;
  return 0;
}

VLIB_INIT_FUNCTION (ike_ring_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "IKE packet rings bypassing linux-cp TAP",
};
