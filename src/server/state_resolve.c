#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/netutils.h>
#include <shared/selector.h>
#include <shared/time_utils.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "state_resolve.h"

// Portability for macOS systems: macOS defines AI_UNUSABLE to mean "no flags"
// and 0 defaults to AI_ADDRCONFIG | AI_V4MAPPED_CFG; on Linux/BSD 0 means "no
// flags" as expected.
#ifndef AI_UNUSABLE
#define AI_UNUSABLE 0
#endif

// Similar portability stuff; macOS defines NODATA and ADDRFAMILY, Linux does
// not.
#ifndef EAI_NODATA
#define EAI_NODATA EAI_NONAME
#endif

#ifndef EAI_ADDRFAMILY
#define EAI_ADDRFAMILY EAI_NONAME
#endif

/* -- Resolve job ----------------------------------------------------------
 * The worker thread never touches the session: it reads its input from the
 * job and writes its output to the job. The job has two owners (the worker and
 * the session) and whoever releases it last frees it. So if the session is
 * closed while the worker is still inside getaddrinfo (e.g. on timeout), the
 * worker frees the job when it ends and nothing writes to freed memory.
 */

typedef struct {
  // Input, copied from the session before the thread starts
  char fqdn[SOCKS_FQDN_CAPACITY];
  u16 port;
  fd_selector s;
  i32 fd;

  // Output, written by the worker before `done` is set
  socks_status status;
  u32 addr_count;
  socks_address *addrs;

  atomic_bool done; // Output is ready
  atomic_int refs;  // Owners left: worker + session
} resolve_job;

/** Drop one reference. Returns true if this was the last one (job freed). */
static bool _job_release(resolve_job *job) {
  if (atomic_fetch_sub(&job->refs, 1) != 1) return false;
  free(job->addrs);
  free(job);
  return true;
}

/* -- Worker accounting -----------------------------------------------------
 * Workers are detached, so nothing joins them. They still use the selector
 * (selector_notify_block), so shutdown must not destroy it while any of them is
 * running: count them and let shutdown wait until the count drops to zero.
 */

static pthread_mutex_t workers_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t workers_idle = PTHREAD_COND_INITIALIZER;
static u32 workers_active = 0;

static void _worker_started(void) {
  pthread_mutex_lock(&workers_lock);
  workers_active++;
  pthread_mutex_unlock(&workers_lock);
}

static void _worker_finished(void) {
  pthread_mutex_lock(&workers_lock);
  workers_active--;
  if (workers_active == 0) pthread_cond_broadcast(&workers_idle);
  pthread_mutex_unlock(&workers_lock);
}

void resolve_wait_workers(void) {
  pthread_mutex_lock(&workers_lock);
  while (workers_active > 0) pthread_cond_wait(&workers_idle, &workers_lock);
  pthread_mutex_unlock(&workers_lock);
}

/* -- Internal state -------------------------------------------------------- */

struct sd_resolve {
  resolve_job *job; // NULL when no resolve is in flight
};

/* -- DNS Resolution -------------------------------------------------------- */

static void _resolve(resolve_job *job) {
  struct addrinfo *out = NULL;
  struct addrinfo hints = {
    .ai_family = AF_UNSPEC,
    .ai_socktype = SOCK_STREAM,
    .ai_protocol = IPPROTO_TCP,
    // Default ADDRCONFIG may hide valid addresses; this also makes IPv6 only
    // remotes fail with a more accurate network unreachable if the server
    // doesn't have IPv6 configured.
    .ai_flags = AI_UNUSABLE,
  };

  job->status = S5R_SUCCESS;
  i32 res = getaddrinfo(job->fqdn, NULL, &hints, &out);
  if (res != 0) {
    if (res == EAI_NONAME || res == EAI_NODATA || res == EAI_ADDRFAMILY) {
      job->status = S5R_UNREACHABLE_HOST;
    } else {
      job->status = S5R_SERVFAIL;
    }
    goto end;
  }

  for (struct addrinfo *ai = out; ai; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6) {
      job->addr_count++;
    }
  }
  if (job->addr_count == 0) {
    job->status = S5R_SERVFAIL;
    goto end;
  }
  job->addrs = new_array(socks_address, job->addr_count);

  u32 idx = 0;
  for (struct addrinfo *ai = out; ai; ai = ai->ai_next) {
    socks_address *addr = &job->addrs[idx];
    if (!copy_inet_sockaddr(&addr->sa, ai->ai_addr)) continue;
    idx++;
    if (ai->ai_family == AF_INET6) {
      addr->type = S5ADDR_IPV6;
      addr->ipv6.sin6_port = htons(job->port);
    } else {
      addr->type = S5ADDR_IPV4;
      addr->ipv4.sin_port = htons(job->port);
    }
  }

end:
  if (out) freeaddrinfo(out);
}

static void *_resolve_thread(void *arg) {
  resolve_job *job = arg;
  _resolve(job);

  // Copy what we need: after our release the job may be freed by the session
  fd_selector s = job->s;
  i32 fd = job->fd;
  atomic_store(&job->done, true);

  // If we were the last owner the session is gone: nobody to notify.
  // TODO: Handle selector_notify_block failure; the session would otherwise be
  // left waiting until its timeout.
  if (!_job_release(job)) selector_notify_block(s, fd);
  // From here on this thread no longer uses the selector
  _worker_finished();
  return NULL;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_resolve_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Check invariants
  assert(session->addr_count == 0);
  assert(session->fqdn != NULL);

  // State data MUST be null on handoff
  assert(session->state_data.resolve == NULL);
  session->state_data.resolve = new(sd_resolve);
  session->state_data.resolve->job = NULL;

  // The state machine API is designed around the idea that arrival/departure
  // handlers should not do fallible work; we use a writable event on the client
  // FD as the place to resolve and dispatch the correct state.
  selector_set_interest_key(key, OP_WRITE);
}

void sh_resolve_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  sd_resolve *sd = session->state_data.resolve;

  // Leaving while the worker is still running (timeout or session closed):
  // drop our reference; the worker frees the job when it finishes.
  if (sd->job) _job_release(sd->job);

  free(sd);
  session->state_data.resolve = NULL;
}

socks_state sh_resolve_write(selector_key *key) {
  socks_session *session = get_session(key);
  sd_resolve *sd = session->state_data.resolve;

  selector_set_interest_key(key, OP_NOOP);

  session->resolve_started_at = get_monotonic_time();
  session->did_resolve = true;

  // Job with everything the worker needs, so it never reads the session
  resolve_job *job = new(resolve_job);
  *job = (resolve_job){
    .port = session->port,
    .s = key->s,
    .fd = session->client_fd,
  };
  snprintf(job->fqdn, sizeof job->fqdn, "%s", session->fqdn);
  atomic_init(&job->done, false);
  atomic_init(&job->refs, 2);

  // Spawn worker thread for DNS resolve. Count it before it exists so a
  // shutdown can never miss it.
  _worker_started();
  pthread_t thread;
  i32 res = pthread_create(&thread, NULL, _resolve_thread, job);
  if (res != 0) {
    _worker_finished();
    free(job); // No thread: we are the only owner
    session->request_status = S5R_SERVFAIL;
    return ST_SOCKS_REPLY;
  }

  // Detach it; thread will notify selector when done
  pthread_detach(thread);
  sd->job = job;
  return ST_RESOLVE;
}

socks_state sh_resolve_block(selector_key *key) {
  socks_session *session = get_session(key);
  sd_resolve *sd = session->state_data.resolve;

  // Spurious notification (not ours, or not finished yet): keep waiting
  if (!sd->job || !atomic_load(&sd->job->done)) return ST_RESOLVE;

  // Apply the result here, in the selector thread. The fqdn is replaced by the
  // address list (they share a union in the session).
  resolve_job *job = sd->job;
  sd->job = NULL;

  free(session->fqdn);
  session->fqdn = NULL;
  session->request_status = job->status;
  if (job->status == S5R_SUCCESS) {
    session->addr_count = job->addr_count;
    session->addrs = job->addrs;
    job->addrs = NULL; // Ownership moved to the session
  }
  _job_release(job); // Worker already released: this frees it

  return session->request_status == S5R_SUCCESS ? ST_CONNECT : ST_SOCKS_REPLY;
}

socks_state sh_resolve_timeout(selector_key *key) {
  socks_session *session = get_session(key);

  // The worker can't be cancelled (getaddrinfo blocks); sh_resolve_end drops
  // our reference to the job and the worker frees it when it finishes.
  session->request_status = S5R_TTL_EXPIRED;
  return ST_SOCKS_REPLY;
}