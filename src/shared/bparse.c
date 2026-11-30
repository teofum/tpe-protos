#include <stdlib.h>
#include <sys/socket.h>

#include <shared/buffer.h>
#include <shared/types.h>
#include <string.h>

#include "bparse.h"
#include "shared/utils.h"

bp_result bp_read_u8(buffer *buf, u8 *out) {
  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  if (avail < 1) return BP_NEED_MORE;

  *out = read[0];
  buffer_read_adv(buf, 1);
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

bp_result bp_read_u8_var(buffer *buf, u8 *out_n, u8 **out_data) {
  bp_result res = bp_read_u8(buf, out_n);
  if (res != BP_OK) return res;

  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  if (avail < *out_n) return BP_NEED_MORE;

  *out_data = malloc(*out_n);
  memcpy(*out_data, read, *out_n);
  buffer_read_adv(buf, *out_n);
  return BP_OK;
}

bp_result bp_read_string(buffer *buf, char **out) {
  u8 len;
  bp_result res = bp_read_u8(buf, &len);
  if (res != BP_OK) return res;

  usize avail;
  u8 *read = buffer_read_ptr(buf, &avail);
  if (avail < len) return BP_NEED_MORE;

  *out = malloc(len + 1);
  memcpy(*out, read, len);
  (*out)[len] = 0;
  buffer_read_adv(buf, len);
  return BP_OK;
}

isize bp_recv(buffer *buf, i32 fd) {
  buffer_autocompact(buf); // Ensure there is space for writing

  usize avail;
  u8 *write_head = buffer_write_ptr(buf, &avail);
  isize recvd = recv(fd, write_head, avail, 0);

  if (recvd > 0) buffer_write_adv(buf, recvd);

  return recvd;
}
