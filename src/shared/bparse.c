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
  if (avail < 2) return BP_NEED_MORE;

  memcpy(out, read, 2);
  *out = ntohs(*out);
  buffer_read_adv(buf, 2);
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
  isize recvd = recv(fd, write_head, avail, 0);

  if (recvd > 0) buffer_write_adv(buf, recvd);

  return recvd;
}

isize bp_send(buffer *buf, i32 fd) {
  assert(fd != -1);

  usize bytes_left;
  u8 *read_ptr = buffer_read_ptr(buf, &bytes_left);

  isize bytes_sent;
  do {
    bytes_sent = send(fd, read_ptr, bytes_left, MSG_NOSIGNAL);
  } while (bytes_sent == -1 && errno == EINTR);

  if (bytes_sent == -1) return -1;

  buffer_read_adv(buf, bytes_sent);
  buffer_autocompact(buf); // Ensure there is space for writing
  return bytes_sent;
}
