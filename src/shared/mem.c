#include <assert.h>
#include <stdlib.h>

#include <shared/selector.h>

#include "mem.h"

void *safe_calloc(usize n, usize size) {
  assert(n > 0);
  assert(size > 0);
  void *ret = calloc(n, size);
  if (!ret) exit(SELECTOR_ENOMEM);

  return ret;
}
