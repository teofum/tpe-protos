#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <shared/auth.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/netutils.h>
#include <shared/types.h>

#include "client.h"
#include "shared/admin_types.h"
#include "shared/bparse.h"

#define CLIENT_BUF_SIZE 1024

const u8 admin_magic[ADMIN_MAGIC_LEN] = {'A', 'B', 'F', 'R'};

struct client {
  i32 fd;
  buffer in, out;

  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char passwd[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;
};

client *cl_init() {
  client *cli = new(client);
  buffer_inita(&cli->in, CLIENT_BUF_SIZE);
  buffer_inita(&cli->out, CLIENT_BUF_SIZE);
  return cli;
}

void cl_shutdown(client *cli) {
  if (cli->in.data) free(cli->in.data);
  cli->in = (buffer){0};
  if (cli->out.data) free(cli->out.data);
  cli->out = (buffer){0};

  free(cli);
}

admin_status cl_connect(client *cli, const char *uname, const char *passwd) {
  // Assert valid credentials
  // UI should validate; this is just a defensive check
  assert(auth_credential_is_valid(uname));
  assert(auth_credential_is_valid(passwd));

  strncpy(cli->uname, uname, AUTH_MAX_CREDENTIAL_LENGTH);
  strncpy(cli->passwd, passwd, AUTH_MAX_CREDENTIAL_LENGTH);

  struct sockaddr_storage sa;
  socklen_t len;
  build_sockaddr("127.0.0.1", 1081, &sa, &len);

  cli->fd = socket(sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (cli->fd == -1) assert(false);

  i32 res = connect(cli->fd, (struct sockaddr *) &sa, len);
  if (res != 0) {
    perror("connect failed");
    assert(false);
  }

  buffer_reset(&cli->in);
  buffer_reset(&cli->out);

  // Write auth request body to buffer
  usize avail, cur = 0;
  u8 *write_ptr = buffer_write_ptr(&cli->out, &avail);
  assert(avail == CLIENT_BUF_SIZE);

  memcpy(write_ptr, admin_magic, ADMIN_MAGIC_LEN);
  cur += ADMIN_MAGIC_LEN;

  u8 ulen = strlen(uname);
  write_ptr[cur++] = ulen;
  strncpy((char *) write_ptr + cur, uname, ulen);
  cur += ulen;

  u8 plen = strlen(passwd);
  write_ptr[cur++] = plen;
  strncpy((char *) write_ptr + cur, passwd, plen);
  cur += plen;

  buffer_write_adv(&cli->out, ADMIN_MAGIC_LEN + 2 + ulen + plen);

  // Send auth request
  while (buffer_can_read(&cli->out)) {
    isize sent = bp_send(&cli->out, cli->fd);
    if (sent == -1) assert(false);
  }

  // Receive auth response
  isize total_recvd = 0;
  while (total_recvd < 6) {
    isize recvd = bp_recv(&cli->in, cli->fd);
    if (recvd == -1) assert(false);
    if (recvd == 0) assert(false);
    total_recvd += recvd;
  }

  u8 *read_ptr = buffer_read_ptr(&cli->in, &avail);
  assert(avail >= 6);

  res = memcmp(read_ptr, admin_magic, ADMIN_MAGIC_LEN);
  assert(res == 0);

  admin_status status = (admin_status) read_ptr[ADMIN_MAGIC_LEN];
  if (status != AR_SUCCESS) return status;

  cli->role = (auth_role) read_ptr[ADMIN_MAGIC_LEN + 1];
  return status;
}

void cl_disconnect(client *cli) {
  close(cli->fd);
}

auth_role cl_get_role(client *cli) {
  return cli->role;
}
