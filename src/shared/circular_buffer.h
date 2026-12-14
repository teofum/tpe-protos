#ifndef CIRCULAR_BUFFER_HEADER
#define CIRCULAR_BUFFER_HEADER

#include <stdbool.h>

#include <shared/types.h>

typedef struct {
  usize capacity;
  usize el_size;
  usize read, write;
  void *data;
} _cb_base;

#define cbuffer(T)                                                             \
  struct {                                                                     \
    _cb_base _cb;                                                              \
    struct {                                                                   \
      T el_t;                                                                  \
      T *el_ptr_t;                                                             \
    } types[0];                                                                \
  }

void _cb_base_init(_cb_base *cb, usize capacity, usize el_size);
void _cb_base_free(_cb_base *cb);

void _cb_base_pop(_cb_base *cb);
void _cb_base_append(_cb_base *cb, void *data);
void *_cb_base_peek(_cb_base *cb, usize offset);
void *_cb_base_peek_back(_cb_base *cb, usize offset);

bool _cb_base_empty(_cb_base *cb);
bool _cb_base_full(_cb_base *cb);

#endif
