#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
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

/* -- Handlers -------------------------------------------------------------- */

void sh_reply_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Reset the output buffer
  buffer_reset(&session->hs_out);

  // Auth-Reply state doesn't need any internal state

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
  socks_session *session = get_session(key);

  // Destroy handshake output buffer; we won't use it anymore
  free(session->hs_out.data);
  session->hs_out = (buffer){0};
}

socks_state sh_reply_write(selector_key *key) {
  socks_session *session = get_session(key);

  // If write interest is on for remote fd in reply state something's gone wrong
  assert(key->fd == session->client_fd);

  usize bytes_left;
  u8 *read_ptr = buffer_read_ptr(&session->hs_out, &bytes_left);

  isize bytes_sent;
  do {
    bytes_sent = send(key->fd, read_ptr, bytes_left, MSG_NOSIGNAL);
  } while (bytes_sent == -1 && errno == EINTR);

  if (bytes_sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      // Can't send because TCP buffer is full; retry when socket writable
      return ST_SOCKS_REPLY;
    } else {
      return ST_ERROR;
    }
  }

  buffer_read_adv(&session->hs_out, bytes_sent);
  if (bytes_sent == bytes_left) {
    selector_set_interest_key(key, OP_NOOP);     // Clear write interest
    return _next_state(session->request_status); // Done
  }

  return ST_SOCKS_REPLY; // More to send
}
