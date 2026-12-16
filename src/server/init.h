#ifndef INIT_HEADER
#define INIT_HEADER

#include <shared/selector.h>
#include <shared/types.h>

i32 init_passive(
  const char *addr,
  u16 port,
  fd_selector s,
  fd_handler *handler,
  void *data
);

#endif
