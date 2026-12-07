#include <stdlib.h>

#include <server/config.h>

#include "session_buffers.h"

void socks_session_init_buffers(socks_session *session) {
  usize size = config_get().handshake_buffer_size;
  buffer_inita(&session->hs_in, size);
  buffer_inita(&session->hs_out, size);
}

void socks_session_init_relay_buffers(socks_session *session) {
  usize size = config_get().relay_buffer_size;
  if (!session->c2r.data) buffer_inita(&session->c2r, size);
  if (!session->r2c.data) buffer_inita(&session->r2c, size);
}

static void _free_buffer(buffer *b) {
  if (!b->data) return;
  free(b->data);
  *b = (buffer){0};
}

void socks_session_free_buffers(socks_session *session) {
  _free_buffer(&session->hs_in);
  _free_buffer(&session->hs_out);
  _free_buffer(&session->c2r);
  _free_buffer(&session->r2c);
}
