#include <assert.h>
#include <stdbool.h>
#include <string.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "state_relay.h"

#define BUF_SIZE 16 * 1024 // 16KB

/* -- Internal state -------------------------------------------------------- */

struct sd_relay {};

static sd_relay *_sd_init() {
  sd_relay *sd = new(sd_relay);
  return sd;
}

static void _sd_destroy(sd_relay *sd) {
  if (!sd) return;
  free(sd);
}

/* -- I/O ------------------------------------------------------------------- */

static socks_state _read(
  i32 from_fd,
  i32 to_fd,
  buffer *buffer,
  socks_session *session,
  fd_selector s
) {
  // Read handler should never be called on a full buffer
  assert(buffer_can_write(buffer));

  // Receive bytes
  isize recvd = bp_recv(buffer, from_fd);
  if (recvd < 0) return ST_ERROR;

  // EOF
  if (recvd == 0) {
    // TODO close this side of the relay
  }

  // Clear read interest on source if buffer is full
  if (!buffer_can_write(buffer)) selector_clear_interest(s, from_fd, OP_READ);

  // Set write interest on target if buffer has new data
  if (buffer_can_read(buffer)) selector_append_interest(s, to_fd, OP_WRITE);

  return ST_RELAY;
}

static socks_state _read_from_client(socks_session *ses, fd_selector s) {
  return _read(ses->client_fd, ses->remote_fd, &ses->c2r, ses, s);
}

static socks_state _read_from_remote(socks_session *ses, fd_selector s) {
  return _read(ses->remote_fd, ses->client_fd, &ses->r2c, ses, s);
}

static socks_state _write(
  i32 to_fd,
  i32 from_fd,
  buffer *buffer,
  socks_session *session,
  fd_selector s
) {
  // Write handler should never be called on an empty buffer
  assert(buffer_can_read(buffer));

  isize sent = bp_send(buffer, to_fd);
  if (sent <= 0) return ST_ERROR;

  // Clear write interest on target if buffer is empty
  if (!buffer_can_read(buffer)) selector_clear_interest(s, to_fd, OP_WRITE);

  // Set write interest on target if buffer has available space
  if (buffer_can_write(buffer)) selector_append_interest(s, from_fd, OP_READ);

  return ST_RELAY;
}

static socks_state _write_to_client(socks_session *ses, fd_selector s) {
  return _write(ses->client_fd, ses->remote_fd, &ses->c2r, ses, s);
}

static socks_state _write_to_remote(socks_session *ses, fd_selector s) {
  return _write(ses->remote_fd, ses->client_fd, &ses->r2c, ses, s);
}

/* -- Handlers -------------------------------------------------------------- */

void sh_relay_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.relay == NULL);
  session->state_data.relay = _sd_init();

  // Initialize relay buffers
  buffer_inita(&session->c2r, BUF_SIZE);
  buffer_inita(&session->r2c, BUF_SIZE);

  // Notify read interests
  selector_set_interest(key->s, session->client_fd, OP_READ);
  selector_set_interest(key->s, session->remote_fd, OP_READ);
}

void sh_relay_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  _sd_destroy(session->state_data.relay);
  session->state_data.relay = NULL;
}

socks_state sh_relay_read(selector_key *key) {
  socks_session *session = get_session(key);
  if (key->fd == session->client_fd) return _read_from_client(session, key->s);
  if (key->fd == session->remote_fd) return _read_from_remote(session, key->s);
  assert(false); // Invalid fd
}

socks_state sh_relay_write(selector_key *key) {
  socks_session *session = get_session(key);
  if (key->fd == session->client_fd) return _write_to_client(session, key->s);
  if (key->fd == session->remote_fd) return _write_to_remote(session, key->s);
  assert(false); // Invalid fd
}
