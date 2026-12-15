#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>

#include <shared/buffer.h>
#include <shared/types.h>
#include <shared/utils.h>
#include <string.h>

#include "bparse.h"

bp_result bp_read_u8(buffer *buf, u8 *out) {
  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  if (avail < 1) return BP_NEED_MORE;

  *out = read[0];
  buffer_read_adv(buf, 1);
  return BP_OK;
}

bp_result bp_read_u16(buffer *buf, u16 *out) {
  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  if (avail < sizeof(u16)) return BP_NEED_MORE;

  memcpy(out, read, sizeof(u16));
  *out = ntohs(*out);
  buffer_read_adv(buf, sizeof(u16));
  return BP_OK;
}

bp_result bp_read_u32(buffer *buf, u32 *out) {
  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  if (avail < sizeof(u32)) return BP_NEED_MORE;

  memcpy(out, read, sizeof(u32));
  *out = ntohl(*out);
  buffer_read_adv(buf, sizeof(u32));
  return BP_OK;
}

bp_result bp_expect_u8(buffer *buf, u8 expected) {
  u8 read;
  bp_result res = bp_read_u8(buf, &read);
  if (res != BP_OK) return res;

  return (read == expected) ? BP_OK : BP_NO_MATCH;
}

bp_result bp_read_u8_array(buffer *buf, usize n, usize *out_n, u8 *out_data) {
  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  *out_n = min(avail, n);
  memcpy(out_data, read, *out_n);
  buffer_read_adv(buf, *out_n);

  return (avail < n) ? BP_NEED_MORE : BP_OK;
}

isize bp_recv(buffer *buf, i32 fd) {
  assert(fd != -1);
  buffer_autocompact(buf); // Ensure there is space for writing

  usize avail;
  u8 *write_head = buffer_write_ptr(buf, &avail);

  isize recvd;
  do {
    recvd = recv(fd, write_head, avail, 0);
  } while (recvd == -1 && errno == EINTR);

  if (recvd > 0) buffer_write_adv(buf, recvd);

  return recvd;
}

isize bp_send(buffer *buf, i32 fd) {
  assert(fd != -1);

  usize avail;
  u8 *read_head = buffer_read_ptr(buf, &avail);

  isize sent;
  do {
    sent = send(fd, read_head, avail, MSG_NOSIGNAL);
  } while (sent == -1 && errno == EINTR);

  if (sent == -1) return -1;

  buffer_read_adv(buf, sent);
  buffer_autocompact(buf); // Ensure there is space for writing
  return sent;
}
