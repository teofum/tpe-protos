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

#define cb_init(cb, capacity)                                                  \
  _cb_base_init(&(cb)->_cb, (capacity), sizeof((cb)->types->el_t))

#define cb_free(cb) _cb_base_free(&(cb)->_cb)

#define cb_pop(cb) _cb_base_pop(&(cb)->_cb)

#define cb_append(cb, data)                                                    \
  ({                                                                           \
    typeof((cb)->types->el_ptr_t) _data = (data);                              \
    _cb_base_append(&(cb)->_cb, _data);                                        \
  })

#define cb_append_val(cb, value)                                               \
  ({                                                                           \
    typeof((cb)->types->el_t) _value = (value);                                \
    _cb_base_append(&(cb)->_cb, &_value);                                      \
  })

#define cb_peek(cb, offset)                                                    \
  ((typeof((cb)->types->el_ptr_t)) _cb_base_peek(&(cb)->_cb, (offset)))

#define cb_peek_back(cb, offset)                                               \
  ((typeof((cb)->types->el_ptr_t)) _cb_base_peek_back(&(cb)->_cb, (offset)))

#define cb_empty(cb) _cb_base_empty(&(cb)->_cb)
#define cb_full(cb) _cb_base_full(&(cb)->_cb)
#define cb_len(cb) _cb_base_len(&(cb)->_cb)

void _cb_base_init(_cb_base *cb, usize capacity, usize el_size);
void _cb_base_free(_cb_base *cb);

void _cb_base_pop(_cb_base *cb);
void _cb_base_append(_cb_base *cb, void *data);
void *_cb_base_peek(_cb_base *cb, usize offset);
void *_cb_base_peek_back(_cb_base *cb, usize offset);

bool _cb_base_empty(_cb_base *cb);
bool _cb_base_full(_cb_base *cb);
usize _cb_base_len(_cb_base *cb);

#endif
