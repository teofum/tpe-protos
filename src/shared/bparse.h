#ifndef BPARSE_HEADER
#define BPARSE_HEADER

/**
 * bparse.h - Binary parsing utils
 * Library of functions that wrap buffer reads/writes, useful for parsing
 * binary data.
 */

#include <shared/buffer.h>
#include <shared/types.h>

typedef enum {
  BP_OK,
  BP_NEED_MORE,
  BP_NO_MATCH,
} bp_result;

bp_result bp_read_u8(buffer *buf, u8 *out);

bp_result bp_expect_u8(buffer *buf, u8 expected);

bp_result bp_read_u8_array(buffer *buf, usize n, usize *out_n, u8 *out_data);

bp_result bp_read_u8_var(buffer *buf, u8 *out_n, u8 **out_data);

bp_result bp_read_string(buffer *buf, char **out);

isize bp_recv(buffer *buf, i32 fd);

#endif
