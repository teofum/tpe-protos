#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <server/access_log.h>
#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/time_utils.h>
#include <shared/types.h>

#include "state_reply.h"

#define REPLY_SIZE(ip_size) (4 + ip_size + sizeof(u16))

/* -- State machine logic --------------------------------------------------- */

static socks_state _next_state(socks_status status) {
  // Close the connection after sending an error response.
  return status == S5R_SUCCESS ? ST_RELAY : ST_ERROR;
}

static usize _build_reply(socks_session *session, u8 *write_ptr) {
  write_ptr[0] = SOCKS_VER;
  write_ptr[1] = session->request_status;
  write_ptr[2] = 0x00;

  if (session->request_status == S5R_SUCCESS) {
    // If we reach a success reply there MUST be one valid address for the reply
    assert(session->addr_count == 1 && session->addrs[0].type != S5ADDR_DNAME);

    write_ptr[3] = session->addrs[0].type;
    if (session->addrs[0].type == S5ADDR_IPV6) {
      void *port_ptr = write_ptr + 4 + IPV6_LEN;
      memcpy(write_ptr + 4, &session->addrs[0].ipv6.sin6_addr, IPV6_LEN);
      memcpy(port_ptr, &session->addrs[0].ipv6.sin6_port, sizeof(u16));
      return REPLY_SIZE(IPV6_LEN);
    } else {
      void *port_ptr = write_ptr + 4 + IPV4_LEN;
      memcpy(write_ptr + 4, &session->addrs[0].ipv4.sin_addr, IPV4_LEN);
      memcpy(port_ptr, &session->addrs[0].ipv4.sin_port, sizeof(u16));
      return REPLY_SIZE(IPV4_LEN);
    }
  } else {
    // Valid, but unused zeroed-out address/port fields on error response
    write_ptr[3] = S5ADDR_IPV4;
    memset(write_ptr + 4, 0, IPV4_LEN + sizeof(u16));
    return REPLY_SIZE(IPV4_LEN);
  }
}

static const socks_address *_connected_address(const socks_session *session) {
  return session->request_status == S5R_SUCCESS
           ? &session->access.connected_addr
           : NULL;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_reply_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  access_log_connect(
    &session->access,
    _connected_address(session),
    session->request_status
  );

  // Reset the output buffer
  buffer_reset(&session->hs_out);

  // Reply state doesn't need any internal state

  // Fill out buffer with reply
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&session->hs_out, &avail);
  assert(avail >= REPLY_SIZE(IPV6_LEN));
  usize actual_size = _build_reply(session, write_ptr);
  buffer_write_adv(&session->hs_out, actual_size);

  // Notify write interest
  selector_set_interest(key->s, session->client_fd, OP_WRITE);
}

void sh_reply_end(u32 state, selector_key *key) {
  // Nothing to cleanup
}

socks_state sh_reply_write(selector_key *key) {
  socks_session *session = get_session(key);

  // If write interest is on for remote fd in reply state something's gone wrong
  assert(key->fd == session->client_fd);

  isize sent = bp_send(&session->hs_out, key->fd);
  if (sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      // Can't send because TCP buffer is full; retry when socket writable
      return ST_SOCKS_REPLY;
    } else {
      return ST_ERROR;
    }
  }

  if (!buffer_can_read(&session->hs_out)) {
    session->outcome = SES_REPLIED;
    session->replied_at = get_monotonic_time();
    selector_set_interest_key(key, OP_NOOP);     // Clear write interest
    return _next_state(session->request_status); // Done
  }

  return ST_SOCKS_REPLY; // More to send
}
