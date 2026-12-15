#include <string.h>

#include <shared/mem.h>

#include "circular_buffer.h"

#define _next(x, cb) (((x) == ((cb)->capacity - 1)) ? 0 : ((x) + 1))
#define _prev(x, cb) (((x) == 0) ? ((cb)->capacity - 1) : ((x) - 1))

void _cb_base_init(_cb_base *cb, usize capacity, usize el_size) {
  *cb = (_cb_base){
    .capacity = capacity,
    .el_size = el_size,
    .data = safe_calloc(capacity, el_size),
  };
}

void _cb_base_free(_cb_base *cb) {
  if (cb->data) free(cb->data);
  memset(cb, 0, sizeof(_cb_base));
}

void _cb_base_pop(_cb_base *cb) {
  if (!_cb_base_empty(cb)) cb->read = _next(cb->read, cb);
}

void _cb_base_append(_cb_base *cb, void *data) {
  memcpy(cb->data + cb->write * cb->el_size, data, cb->el_size);
  if (_cb_base_full(cb)) cb->read = _next(cb->read, cb);
  cb->write = _next(cb->write, cb);
}

void *_cb_base_peek(_cb_base *cb, usize offset) {
  usize _offset = cb->read;
  for (; offset; offset--) _offset = _next(_offset, cb);
  return cb->data + _offset * cb->el_size;
}

void *_cb_base_peek_back(_cb_base *cb, usize offset) {
  usize _offset = _prev(cb->write, cb);
  for (; offset; offset--) _offset = _prev(_offset, cb);
  return cb->data + _offset * cb->el_size;
}

bool _cb_base_empty(_cb_base *cb) {
  return cb->read == cb->write;
}

bool _cb_base_full(_cb_base *cb) {
  return cb->read == _next(cb->write, cb);
}

usize _cb_base_len(_cb_base *cb) {
  if (cb->write >= cb->read) return cb->write - cb->read;
  return cb->write + cb->capacity - cb->read;
}
