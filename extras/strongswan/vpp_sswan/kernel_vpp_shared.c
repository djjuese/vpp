/*
 * Copyright (c) 2022 Intel and/or its affiliates.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <unistd.h>
#include <library.h>
#include <utils/debug.h>
#include <threading/thread.h>
#include <threading/condvar.h>
#include <threading/mutex.h>
#include <collections/array.h>
#include <collections/hashtable.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vlibapi/socket_client.h>
#include <vlibapi/memclnt.api_enum.h>

#include "kernel_vpp_shared.h"

#define vl_typedefs
/* Include the (first) vlib-api API definition layer */
#include <vlibapi/vl_memory_api_h.h>
/* Include the current layer (third) vpp API definition layer */
#include <vpp/api/vpe_types.api.h>
#include <vpp/api/vpe.api.h>
#undef vl_typedefs

typedef struct private_vac_t private_vac_t;
typedef struct vl_api_header_t vl_api_header_t;
typedef struct vl_api_rheader_t vl_api_rheader_t;
typedef struct want_event_reply_t want_event_reply_t;

vac_t *vac;

/**
 * Private variables and functions of vac_t class.
 */
struct private_vac_t
{

  /**
   * public part of the vac_t object.
   */
  vac_t public;

  /**
   * Timeout for VPP API replies, in seconds
   */
  uint16_t read_timeout;

  /**
   * Configurable backpressure retries when VPP API input queue is full
   */
  int api_queue_retries;
  int api_queue_retry_us;
  int reply_poll_us;

  /**
   * True if connected to VPP vlib
   */
  bool connected_to_vlib;

  /**
   * True if receive thread is running
   */
  bool rx_is_running;

  /**
   * Receive thread
   */
  thread_t *rx;

  /**
   * Mutex to lock receive queue
   */
  mutex_t *queue_lock;

  /**
   * Condition variable rx thread susspend
   */
  condvar_t *suspend_cv;

  /**
   * Condition variable rx thread resume
   */
  condvar_t *resume_cv;

  /**
   * Mutex to lock send VPP API message entries
   */
  mutex_t *entries_lock;

  /**
   * VPP API message entries currently active, uintptr_t seq => entry_t
   */
  hashtable_t *entries;

  /**
   * Mutex to lock VPP API event entries
   */
  mutex_t *events_lock;

  /**
   * VPP API event entries currently active, uintptr_t id = event_t
   */
  hashtable_t *events;

  /**
   * Current sequence number for VPP API messages
   */
  refcount_t seq;

  /**
   * Optional callback invoked for async fire-and-batch API replies
   */
  mutex_t *async_lock;
  event_cb_t async_reply_cb;
  void *async_reply_ctx;
};

/**
 * VPP API message header
 */
struct vl_api_header_t
{

  /** message ID */
  uint16_t _vl_msg_id;

  /** opaque cookie to identify the client */
  uint32_t client_index;

  /** client context, to match reply with request */
  uint32_t context;
} __attribute__ ((packed));

/**
 * VPP API response message header
 */
struct vl_api_rheader_t
{

  /** message ID */
  uint16_t _vl_msg_id;

  /** opaque cookie to identify the client */
  uint32_t context;
} __attribute__ ((packed));

/**
 * VPP API register event response message header
 */
struct want_event_reply_t
{

  /** message ID */
  uint16_t _vl_msg_id;

  /** opaque cookie to identify the client */
  uint32_t context;

  /** retrun code for the request */
  int32_t retval;
} __attribute__ ((packed));

/**
 * VPP API request entry the answer for a waiting thread is collected in
 */
typedef struct
{
  /** Condition variable thread is waiting */
  condvar_t *condvar;
  /** Array of reply msgs in a multi-message response, as struct rmsgbuf_t */
  array_t *rmsgs;
  /** All response messages received? */
  bool complete;
  /** Is VPP API dump? */
  bool is_dump;
} entry_t;

/**
 * Reply message buffer
 */
typedef struct
{
  /** Data length */
  uint32_t data_len;
  /** Reply data */
  uint8_t data[0];
} rmsgbuf_t;

/**
 * VPP API event entry
 */
typedef struct
{
  /** Event callback */
  event_cb_t cb;
  /** User data passed to callback */
  void *ctx;
} event_t;

/**
 * Free VPP API message
 */
static void
vac_free (void *msg)
{
  vl_msg_api_free (msg);
}

/**
 * Process a single VPP API message
 */
static void
vac_api_handler (private_vac_t *this, void *msg)
{
  vl_api_rheader_t *rmp;
  entry_t *entry;
  rmsgbuf_t *rmsg;
  uintptr_t seq, event_id;
  u16 id = ntohs (*((u16 *) msg));
  msgbuf_t *msgbuf = (msgbuf_t *) (((u8 *) msg) - offsetof (msgbuf_t, data));
  int l = ntohl (msgbuf->data_len);
  event_t *event;

  if (l == 0)
    {
      DBG2 (DBG_KNL, "vac msg ID %d has wrong len %d", id, l);
      vac_free (msg);
      return;
    }

  rmp = (void *) msg;
  seq = (uintptr_t) rmp->context;

  /* High bit marks pipelined non-blocking send_async() replies: handle in O(1)
   * without touching entries_lock or condvars. */
  if (seq & 0x80000000u)
    {
      this->async_lock->lock (this->async_lock);
      if (this->async_reply_cb)
	this->async_reply_cb ((char *) msg, l, this->async_reply_ctx);
      this->async_lock->unlock (this->async_lock);
      vac_free (msg);
      return;
    }

  this->entries_lock->lock (this->entries_lock);
  entry = this->entries->get (this->entries, (void *) seq);
  if (entry)
    {
      if (entry->is_dump)
	{
	  u16 msg_id =
	    vl_msg_api_get_msg_index ((u8 *) "control_ping_reply_f6b0b8ca");
	  if (id == msg_id)
	    {
	      entry->complete = TRUE;
	      entry->condvar->signal (entry->condvar);
	      vac_free (msg);
	      this->entries_lock->unlock (this->entries_lock);
	      return;
	    }
	}
      else
	{
	  entry->complete = TRUE;
	  entry->condvar->signal (entry->condvar);
	}

      rmsg = malloc (l + sizeof (msgbuf_t));
      rmsg->data_len = l;
      memcpy (rmsg->data, msg, l);
      array_insert (entry->rmsgs, ARRAY_TAIL, rmsg);
    }
  else
    {
      this->events_lock->lock (this->events_lock);
      event_id = (uintptr_t) id;
      event = this->events->get (this->events, (void *) event_id);
      if (event)
	event->cb (msg, l, event->ctx);
      else
	DBG1 (DBG_KNL, "received unknown vac msg seq %u id %d len %d, ignored",
	      seq, id, l);
      this->events_lock->unlock (this->events_lock);
    }

  this->entries_lock->unlock (this->entries_lock);
  vac_free (msg);
}

/**
 * VPP API receive thread
 */
static void *
vac_rx_thread_fn (private_vac_t *this)
{
  svm_queue_t *q;
  api_main_t *am = vlibapi_get_main ();
  vl_api_memclnt_keepalive_t *mp;
  vl_api_memclnt_keepalive_reply_t *rmp;
  uword msg;

  vl_api_memclnt_keepalive_reply_t *pending = NULL;
  q = am->vl_input_queue;

  const u16 msg_id_rx_thread_exit =
    vl_msg_api_get_msg_index ((u8 *) "rx_thread_exit_c3a3a452");
  const u16 msg_id_memclnt_rx_thread_suspend =
    vl_msg_api_get_msg_index ((u8 *) "memclnt_rx_thread_suspend_c3a3a452");
  const u16 msg_id_memclnt_read_timeout =
    vl_msg_api_get_msg_index ((u8 *) "memclnt_read_timeout_c3a3a452");
  const u16 msg_id_memclnt_keepalive =
    vl_msg_api_get_msg_index ((u8 *) "memclnt_keepalive_51077d14");

  while (TRUE)
    {
      /* Never block the only RX thread on the opposite queue. VPP may
       * itself be waiting for us to free a slot in the reply queue. */
      if (pending &&
          !svm_queue_add (vl_shmem_get_input_queue (am->shmem_hdr), (u8 *) &pending, 1))
        pending = NULL;
      if (svm_queue_sub (q, (u8 *) &msg, pending || this->reply_poll_us ?
                         SVM_Q_NOWAIT : SVM_Q_WAIT, 0))
        {
          usleep (pending ? 10 : this->reply_poll_us);
          continue;
        }
	{
	  u16 id = ntohs (*((u16 *) msg));

	  if (msg_id_rx_thread_exit == id)
	    {
	      if (pending)
                vl_msg_api_free (pending);
              vl_msg_api_free ((void *) msg);
	      DBG3 (DBG_KNL, "vac received rx thread exit [%d]",
		    msg_id_rx_thread_exit);
	      thread_exit (NULL);
	      return NULL;
	    }
	  else if (msg_id_memclnt_rx_thread_suspend == id)
	    {
	      vl_msg_api_free ((void *) msg);
	      this->queue_lock->lock (this->queue_lock);
	      this->suspend_cv->signal (this->suspend_cv);
	      this->resume_cv->wait (this->resume_cv, this->queue_lock);
	      this->queue_lock->unlock (this->queue_lock);
	      DBG3 (DBG_KNL, "vac received rx thread suspend [%d]",
		    msg_id_memclnt_rx_thread_suspend);
	    }
	  else if (msg_id_memclnt_read_timeout == id)
	    {
	      DBG3 (DBG_KNL, "vac received read timeout [%d]",
		    msg_id_memclnt_read_timeout);
	      vl_msg_api_free ((void *) msg);
	    }
	  else if (msg_id_memclnt_keepalive == id)
	    {
	      mp = (void *) msg;
	      rmp = vl_msg_api_alloc (sizeof (*rmp));
	      memset (rmp, 0, sizeof (*rmp));
	      u16 msg_id = vl_msg_api_get_msg_index (
		(u8 *) "memclnt_keepalive_reply_e8d4e804");
	      rmp->_vl_msg_id = ntohs (msg_id);
	      rmp->context = mp->context;
	      /* A newer keepalive supersedes any still pending heartbeat. */
              if (pending)
                vl_msg_api_free (pending);
              pending = rmp;
	      vl_msg_api_free ((void *) msg);
	      DBG3 (DBG_KNL, "vac received keepalive %d",
		    msg_id_memclnt_keepalive);
	    }
	  else
	    vac_api_handler (this, (void *) msg);
	}
    }

  return NULL;
}

METHOD (vac_t, destroy, void, private_vac_t *this)
{
  if (this->connected_to_vlib)
    {
      if (this->rx)
	{
	  api_main_t *am = vlibapi_get_main ();
	  vl_api_rx_thread_exit_t *ep;
	  ep = vl_msg_api_alloc (sizeof (*ep));
	  memset (ep, 0, sizeof (*ep));
	  u16 msg_id =
	    vl_msg_api_get_msg_index ((u8 *) "rx_thread_exit_c3a3a452");
	  ep->_vl_msg_id = ntohs (msg_id);
	  vl_msg_api_send_shmem (am->vl_input_queue, (u8 *) &ep);
	  this->rx->join (this->rx);
	}
      vl_socket_client_disconnect ();
    }

  this->queue_lock->destroy (this->queue_lock);
  this->suspend_cv->destroy (this->suspend_cv);
  this->resume_cv->destroy (this->resume_cv);
  this->entries->destroy (this->entries);
  this->entries_lock->destroy (this->entries_lock);
  this->events->destroy (this->events);
  this->async_lock->destroy (this->async_lock);
  this->events_lock->destroy (this->events_lock);

  vac = NULL;
  free (this);
}

/**
 * Write a VPP API message to shared memory
 */
static status_t
vac_write (private_vac_t *this, char *p, int l, uint32_t ctx)
{
  api_main_t *am = vlibapi_get_main ();
  vl_api_header_t *mp;
  svm_queue_t *q;

  if (!this->connected_to_vlib)
    return FAILED;

  mp = vl_msg_api_alloc (l);
  if (!mp)
    return FAILED;

  memcpy (mp, p, l);
  mp->client_index = am->my_client_index;
  mp->context = ctx;
  q = vl_shmem_get_input_queue (am->shmem_hdr);
  /* Configurable backpressure retry if VPP's shared-memory API queue is full */
  for (int retry = 0; retry < this->api_queue_retries; retry++)
    {
      if (!svm_queue_add (q, (u8 *) &mp, 1))
	return SUCCESS;
      if (retry >= 8 && this->api_queue_retry_us > 0)
	usleep (this->api_queue_retry_us);
    }
  DBG1 (DBG_KNL, "vac vpe_api_write failed (queue full)");
  vac_free (mp);
  return FAILED;
}

/**
 * Clean up a thread waiting entry
 */
static void
destroy_entry (entry_t *entry)
{
  entry->condvar->destroy (entry->condvar);
  array_destroy_function (entry->rmsgs, (void *) free, NULL);
  free (entry);
}

/**
 * Send VPP API message and wait for a reply
 */
static status_t
send_vac (private_vac_t *this, char *in, int in_len, char **out, int *out_len,
	  bool is_dump)
{
  entry_t *entry;
  uint32_t ctx;
  do
    ctx = ref_get (&this->seq) & 0x7fffffffu;
  while (!ctx);
  uintptr_t seq = (uintptr_t) ctx;
  rmsgbuf_t *rmsg;
  char *ptr;
  int i;

  this->entries_lock->lock (this->entries_lock);
  INIT (entry, .condvar = condvar_create (CONDVAR_TYPE_DEFAULT),
	.rmsgs = array_create (0, 0), .is_dump = is_dump, );
  this->entries->put (this->entries, (void *) seq, entry);

  /* RX must keep draining replies while the request queue is full. */
  this->entries_lock->unlock (this->entries_lock);
  status_t rv = vac_write (this, in, in_len, ctx);
  if (rv == SUCCESS && is_dump)
    {
      vl_api_control_ping_t ping = { 0 };
      ping._vl_msg_id = htons (
        vl_msg_api_get_msg_index ((u8 *) "control_ping_51077d14"));
      rv = vac_write (this, (char *) &ping, sizeof (ping), ctx);
    }
  this->entries_lock->lock (this->entries_lock);
  if (rv != SUCCESS)
    {
      this->entries->remove (this->entries, (void *) seq);
      this->entries_lock->unlock (this->entries_lock);
      destroy_entry (entry);
      return FAILED;
    }

  while (!entry->complete)
    {
      if (this->read_timeout)
	{
	  if (entry->condvar->timed_wait (entry->condvar, this->entries_lock,
					  this->read_timeout * 1000))
	    {
	      break;
	    }
	}
      else
	{
	  entry->condvar->wait (entry->condvar, this->entries_lock);
	}
    }

  this->entries->remove (this->entries, (void *) seq);
  this->entries_lock->unlock (this->entries_lock);

  if (!entry->complete)
    {
      destroy_entry (entry);
      DBG1 (DBG_KNL, "vac timeout");
      return OUT_OF_RES;
    }

  for (i = 0, *out_len = 0; i < array_count (entry->rmsgs); i++)
    {
      array_get (entry->rmsgs, i, &rmsg);
      *out_len += rmsg->data_len;
    }
  ptr = malloc (*out_len);
  *out = ptr;
  while (array_remove (entry->rmsgs, ARRAY_HEAD, &rmsg))
    {
      memcpy (ptr, rmsg->data, rmsg->data_len);
      ptr += rmsg->data_len;
      free (rmsg);
    }

  destroy_entry (entry);

  return SUCCESS;
}

METHOD (vac_t, vac_send, status_t, private_vac_t *this, char *in, int in_len,
	char **out, int *out_len)
{
  return send_vac (this, in, in_len, out, out_len, FALSE);
}

METHOD (vac_t, vac_send_dump, status_t, private_vac_t *this, char *in,
	int in_len, char **out, int *out_len)
{
  return send_vac (this, in, in_len, out, out_len, TRUE);
}

METHOD (vac_t, vac_send_async, status_t, private_vac_t *this, char *in,
	int in_len, uint32_t tag)
{
  uint32_t ctx = 0x80000000u | (tag & 0x7fffffffu);
  return vac_write (this, in, in_len, ctx);
}

METHOD (vac_t, vac_set_async_reply_cb, void, private_vac_t *this,
	event_cb_t cb, void *ctx)
{
  if (!cb)
    {
      /* Order the final deletes before callback teardown on the same queue. */
      vl_api_control_ping_t ping = { 0 };
      char *out = NULL;
      int len;
      ping._vl_msg_id = htons (
        vl_msg_api_get_msg_index ((u8 *) "control_ping_51077d14"));
      if (send_vac (this, (char *) &ping, sizeof (ping), &out, &len, FALSE))
        DBG1 (DBG_KNL, "vac failed to drain async replies");
      free (out);
    }
  this->async_lock->lock (this->async_lock);
  this->async_reply_cb = cb;
  this->async_reply_ctx = ctx;
  this->async_lock->unlock (this->async_lock);
}

METHOD (vac_t, register_event, status_t, private_vac_t *this, char *in,
	int in_len, event_cb_t cb, uint16_t event_id, void *ctx)
{
  char *out;
  int out_len;
  want_event_reply_t *rmp;
  uintptr_t id = (uintptr_t) event_id;
  event_t *event;

  status_t status = vac->send (vac, in, in_len, &out, &out_len);
  vl_msg_api_free (in);
  if (status != SUCCESS)
    return FAILED;
  rmp = (void *) out;
  if (rmp->retval)
    {
      free (out);
      return FAILED;
    }
  free (out);
  this->events_lock->lock (this->events_lock);
  INIT (event, .cb = cb, .ctx = ctx, );
  this->events->put (this->events, (void *) id, event);
  this->events_lock->unlock (this->events_lock);

  return SUCCESS;
}

METHOD (vac_t, unregister_event, void, private_vac_t *this, uint16_t event_id)
{
  this->events_lock->lock (this->events_lock);
  free (this->events->remove (this->events, (void *) (uintptr_t) event_id));
  this->events_lock->unlock (this->events_lock);
}

vac_t *
vac_create (char *name)
{
  private_vac_t *this;

  INIT(this,
            .public = {
                    .destroy = _destroy,
                    .send = _vac_send,
                    .send_dump = _vac_send_dump,
                    .send_async = _vac_send_async,
                    .set_async_reply_cb = _vac_set_async_reply_cb,
                    .register_event = _register_event,
            .unregister_event = _unregister_event,
            },
            .rx_is_running = FALSE,
            .read_timeout = lib->settings->get_int(lib->settings,
                            "%s.plugins.kernel-vpp.read_timeout", 0, lib->ns),
            .api_queue_retries = lib->settings->get_int(lib->settings,
                            "%s.plugins.kernel-vpp.api_queue_retries", 2000, lib->ns),
            .api_queue_retry_us = lib->settings->get_int(lib->settings,
                            "%s.plugins.kernel-vpp.api_queue_retry_us", 20, lib->ns),
            .queue_lock = mutex_create(MUTEX_TYPE_DEFAULT),
            .suspend_cv = condvar_create(CONDVAR_TYPE_DEFAULT),
            .resume_cv = condvar_create(CONDVAR_TYPE_DEFAULT),
            .entries_lock = mutex_create(MUTEX_TYPE_RECURSIVE),
            .entries = hashtable_create(hashtable_hash_ptr, hashtable_equals_ptr, 256),
            .events_lock = mutex_create(MUTEX_TYPE_DEFAULT),
            .events = hashtable_create(hashtable_hash_ptr, hashtable_equals_ptr, 16),
            .seq = 0,
            .async_lock = mutex_create(MUTEX_TYPE_DEFAULT),
            .async_reply_cb = NULL,
            .async_reply_ctx = NULL,
    );

  clib_mem_init (0, 256 << 20);

  if (vl_socket_client_connect (lib->settings->get_str (lib->settings,
							"%s.plugins.kernel-vpp.api_socket",
							"/run/vpp/api.sock", lib->ns),
				name, 0 /* default buffers */))
    {
      DBG1 (DBG_KNL, "vac unable to connect");
      destroy (this);
      return NULL;
    }

  /* Messages are exchanged through a private memfd region, own rx thread */
  int depth = lib->settings->get_int (lib->settings,
    "%s.plugins.kernel-vpp.reply_queue_length", 32, lib->ns);
  this->reply_poll_us = lib->settings->get_int (lib->settings,
    "%s.plugins.kernel-vpp.reply_poll_us", 0, lib->ns);
  if (depth < 32 || depth > 65536 || this->reply_poll_us < 0 ||
      this->reply_poll_us > 10000 || vl_socket_client_map_shm () ||
      vl_client_connect_to_vlib_no_rx_pthread_no_map ("pvt", name, depth))
    {
      DBG1 (DBG_KNL, "vac unable to set up the shared memory region");
      vl_socket_client_disconnect ();
      destroy (this);
      return NULL;
    }

  vl_socket_client_enable_disable (0);
  this->connected_to_vlib = TRUE;

  this->rx = thread_create ((thread_main_t) vac_rx_thread_fn, this);
  if (!this->rx)
    {
      destroy (this);
      return NULL;
    }
  this->rx_is_running = TRUE;

  vac = &this->public;
  return &this->public;
}
