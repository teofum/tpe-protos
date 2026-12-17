#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include <server/access_log.h>
#include <server/config.h>
#include <server/metrics_store.h>
#include <server/pop3_sniffer.h>
#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>
#include <sys/socket.h>

#include "state_relay.h"

#define BUF_SIZE 16 * 1024 // 16KB

/* -- Internal state -------------------------------------------------------- */

struct sd_relay {
  bool client_eof;
  bool remote_eof;
  bool client_shutdown;
  bool remote_shutdown;
  pop3_sniffer *pop3;
};

static sd_relay *_sd_init() {
  sd_relay *sd = new(sd_relay);
  return sd;
}

static void _sd_destroy(sd_relay *sd) {
  if (!sd) return;
  free(sd->pop3);
  free(sd);
}

/* -- EOF handling ---------------------------------------------------------- */

static void _on_client_eof(socks_session *session, fd_selector s) {
  sd_relay *sd = session->state_data.relay;
  sd->client_eof = true;
  session_mark_end(session, SES_END_CLIENT_CLOSED);

  selector_clear_interest(s, session->client_fd, OP_READ);
  if (!buffer_can_read(&session->c2r) && !sd->remote_shutdown) {
    shutdown(session->remote_fd, SHUT_WR);
    sd->remote_shutdown = true;
  }
}

static void _on_remote_eof(socks_session *session, fd_selector s) {
  sd_relay *sd = session->state_data.relay;
  sd->remote_eof = true;
  session_mark_end(session, SES_END_REMOTE_CLOSED);

  selector_clear_interest(s, session->remote_fd, OP_READ);
  if (!buffer_can_read(&session->r2c) && !sd->client_shutdown) {
    shutdown(session->client_fd, SHUT_WR);
    sd->client_shutdown = true;
  }
}

static socks_state _on_eof(i32 fd, socks_session *session, fd_selector s) {
  sd_relay *sd = session->state_data.relay;

  if (fd == session->client_fd) {
    _on_client_eof(session, s);
  } else if (fd == session->remote_fd) {
    _on_remote_eof(session, s);
  } else {
    assert(false); // Invalid fd
  }

  if (sd->client_shutdown && sd->remote_shutdown) return ST_DONE;
  return ST_RELAY;
}

/* -- I/O ------------------------------------------------------------------- */

static void _sniff_client_bytes(
  socks_session *session,
  buffer *buffer,
  isize recvd
) {
  sd_relay *sd = session->state_data.relay;
  if (!sd->pop3) return;

  usize pending;
  const u8 *unread = buffer_read_ptr(buffer, &pending);
  const u8 *received = unread + (pending - recvd);
  usize remaining = recvd;
  while (remaining > 0) {
    usize consumed = pop3_sniffer_feed(sd->pop3, received, remaining);
    received += consumed;
    remaining -= consumed;
    if (!pop3_sniffer_ready(sd->pop3)) continue;

    access_log_pop3_cred(
      &session->access,
      pop3_sniffer_username(sd->pop3),
      pop3_sniffer_password(sd->pop3)
    );
    pop3_sniffer_init(sd->pop3);
  }
}

static socks_state _read(
  i32 from_fd,
  i32 to_fd,
  buffer *buffer,
  socks_session *session,
  fd_selector s,
  bool sniff
) {
  // Read handler should never be called on a full buffer
  assert(buffer_can_write(buffer));

  // Receive bytes
  isize recvd = bp_recv(buffer, from_fd);
  if (recvd < 0) return errno == EAGAIN ? ST_RELAY : ST_ERROR;
  if (recvd == 0) return _on_eof(from_fd, session, s);
  session->timeout_restart = true;
  if (sniff) _sniff_client_bytes(session, buffer, recvd);

  if (!buffer_can_write(buffer)) selector_clear_interest(s, from_fd, OP_READ);
  if (buffer_can_read(buffer)) selector_append_interest(s, to_fd, OP_WRITE);

  return ST_RELAY;
}

static socks_state _read_from_client(socks_session *ses, fd_selector s) {
  return _read(ses->client_fd, ses->remote_fd, &ses->c2r, ses, s, true);
}

static socks_state _read_from_remote(socks_session *ses, fd_selector s) {
  return _read(ses->remote_fd, ses->client_fd, &ses->r2c, ses, s, false);
}

static socks_state _write(
  i32 to_fd,
  i32 from_fd,
  buffer *buffer,
  socks_session *session,
  fd_selector s,
  isize *out_sent
) {
  sd_relay *sd = session->state_data.relay;
  bool source_eof =
    from_fd == session->client_fd ? sd->client_eof : sd->remote_eof;
  bool *target_shutdown =
    to_fd == session->client_fd ? &sd->client_shutdown : &sd->remote_shutdown;

  // Write handler should never be called on an empty buffer
  assert(buffer_can_read(buffer));

  isize sent = bp_send(buffer, to_fd);
  if (out_sent) *out_sent = sent;
  if (sent <= 0) return (sent < 0 && errno == EAGAIN) ? ST_RELAY : ST_ERROR;
  session->timeout_restart = true;

  if (!buffer_can_read(buffer)) {
    selector_clear_interest(s, to_fd, OP_WRITE);
    if (source_eof && !(*target_shutdown)) {
      shutdown(to_fd, SHUT_WR);
      *target_shutdown = true;
      if (sd->client_shutdown && sd->remote_shutdown) return ST_DONE;
    }
  }

  if (buffer_can_write(buffer) && !source_eof) {
    selector_append_interest(s, from_fd, OP_READ);
  }

  return ST_RELAY;
}

static socks_state _write_to_client(socks_session *ses, fd_selector s) {
  isize sent = 0;
  socks_state state =
    _write(ses->client_fd, ses->remote_fd, &ses->r2c, ses, s, &sent);
  if (sent > 0) {
    met_data_relayed_r2c(sent);
    ses->access.bytes_remote_to_client += sent;
  }
  return state;
}

static socks_state _write_to_remote(socks_session *ses, fd_selector s) {
  isize sent = 0;
  socks_state state =
    _write(ses->remote_fd, ses->client_fd, &ses->c2r, ses, s, &sent);
  if (sent > 0) {
    met_data_relayed_c2r(sent);
    ses->access.bytes_client_to_remote += sent;
  }
  return state;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_relay_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.relay == NULL);
  session->state_data.relay = _sd_init();

  if (session->access.requested_port == POP3_PORT &&
      config_get().dissectors_enabled) {
    sd_relay *sd = session->state_data.relay;
    sd->pop3 = new(pop3_sniffer);
    pop3_sniffer_init(sd->pop3);
  }

  // Initialize relay buffers
  buffer_inita(&session->c2r, BUF_SIZE);
  buffer_inita(&session->r2c, BUF_SIZE);

  // Notify read interests
  selector_set_interest(key->s, session->client_fd, OP_READ);
  selector_set_interest(key->s, session->remote_fd, OP_READ);
}

void sh_relay_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Clean up
  free(session->c2r.data);
  session->c2r = (buffer){0};
  free(session->r2c.data);
  session->r2c = (buffer){0};

  selector_set_interest(key->s, session->client_fd, OP_NOOP);
  selector_set_interest(key->s, session->remote_fd, OP_NOOP);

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
