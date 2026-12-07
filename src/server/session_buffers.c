#include <stdlib.h>

#include "session_buffers.h"

void socks_session_init_buffers(socks_session *session) {
  session->config = config_get();
  buffer_inita(&session->hs_in, session->config.handshake_buffer_size);
  buffer_inita(&session->hs_out, session->config.handshake_buffer_size);
}

void socks_session_init_relay_buffers(socks_session *session) {
  if (!session->c2r.data)
    buffer_inita(&session->c2r, session->config.relay_buffer_size);
  if (!session->r2c.data)
    buffer_inita(&session->r2c, session->config.relay_buffer_size);
}

static void _free_buffer(buffer *b) {
  free(b->data);
  *b = (buffer){0};
}

void socks_session_free_buffers(socks_session *session) {
  _free_buffer(&session->hs_in);
  _free_buffer(&session->hs_out);
  _free_buffer(&session->c2r);
  _free_buffer(&session->r2c);
}
