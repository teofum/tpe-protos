#ifndef SOCKS_SERVER_HEADER
#define SOCKS_SERVER_HEADER

#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>

typedef struct socks_session socks_session;
typedef struct socks_server socks_server;

socks_server *socks_init(fd_selector s);
void socks_shutdown(socks_server *srv);

#endif
