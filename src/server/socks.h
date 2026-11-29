#ifndef SOCKS_SERVER_HEADER
#define SOCKS_SERVER_HEADER

#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>

typedef enum {
  ST_AWAIT_GREETING,
  ST_AWAIT_AUTH,
  ST_REQUEST,
  ST_RESOLVE,
  ST_CONNECT,
  ST_RELAY,
  ST_DONE,
} socks_state;

typedef struct socks_session socks_session;
typedef struct socks_server socks_server;

socks_server *socks_init();
void socks_shutdown(socks_server *srv);

#endif
