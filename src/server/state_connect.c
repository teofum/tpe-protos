#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "state_connect.h"

/* -- Handlers -------------------------------------------------------------- */

void sh_connect_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Connect state doesn't need any internal state maybe??

  assert(session->addr_count >= 1);
  for_range(i, 0, session->addr_count) {
    const socks_address *addr = &session->addrs[i];
    assert(addr->type != S5ADDR_DNAME);
    //
    //     i32 remote_fd = socket(sa.sa_family, SOCK_STREAM, 0);
    //     if (remote_fd == -1) {
    //       // Die
    //     }
    //
    //     if (connect(remote_fd, &sa, sizeof(sa)) != 0) {
    //       // Die
    //     }
    //
    //     session_add_remote(session, key->s, remote_fd);
  }
}

void sh_connect_end(u32 state, selector_key *key) {
}

socks_state sh_connect_write(selector_key *key) {
  return ST_ERROR; // TODO
}
