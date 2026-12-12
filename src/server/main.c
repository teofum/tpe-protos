#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/signal.h>

#include <server/args.h>
#include <server/auth_store.h>
#include <server/config.h>
#include <server/config_startup.h>
#include <server/socks.h>
#include <shared/selector.h>

static bool exit_requested = false;

static void report_startup_error(
  config_startup_status status,
  const config_startup_error *error
) {
  fprintf(stderr, "configuration: %s\n", config_startup_status_message(status));
  if (status == CONFIG_STARTUP_FILE_ERROR) {
    fprintf(stderr, "  %s", config_file_status_message(error->file.status));
    if (error->file.details.line)
      fprintf(stderr, " at line %zu", error->file.details.line);
    if (error->file.details.key[0])
      fprintf(stderr, " (%s)", error->file.details.key);
    if (error->file.details.system_errno)
      fprintf(stderr, ": %s", strerror(error->file.details.system_errno));
    fputc('\n', stderr);
  } else if (
    status == CONFIG_STARTUP_INVALID_USER ||
    status == CONFIG_STARTUP_DUPLICATE_USER
  ) {
    fprintf(stderr, "  command-line user %zu\n", error->user_index);
  }
}

// parse_args limits credentials to MAX_CRED_LEN, so they always fit auth_user.
_Static_assert(
  MAX_CRED_LEN <= AUTH_MAX_CREDENTIAL_LENGTH,
  "CLI credentials must fit in auth_user"
);

// Copy src into a fixed-size config string. Returns false if it doesn't fit.
static bool copy_config_string(char *dst, usize capacity, const char *src) {
  usize len = strlen(src);
  if (len >= capacity) return false;
  memcpy(dst, src, len + 1);
  return true;
}

/**
 * Translate parsed command line arguments into config_startup overrides.
 * Only options given on the command line are marked, so the config file and
 * defaults keep the rest. users must have room for MAX_USERS entries and stay
 * alive until config_startup_initialize returns.
 * Returns false if an address is too long to fit in server_config.
 */
static bool options_from_args(
  const struct socks5args *args,
  auth_user *users,
  config_startup_options *options
) {
  *options = (config_startup_options){.file_path = args->config_path};
  config_startup_overrides *ov = &options->overrides;

  if (args->socks_addr) {
    if (!copy_config_string(
          ov->values.socks_address,
          sizeof(ov->values.socks_address),
          args->socks_addr
        ))
      return false;
    ov->fields |= CONFIG_OVERRIDE_SOCKS_ADDRESS;
  }
  if (args->mng_addr) {
    if (!copy_config_string(
          ov->values.admin_address,
          sizeof(ov->values.admin_address),
          args->mng_addr
        ))
      return false;
    ov->fields |= CONFIG_OVERRIDE_ADMIN_ADDRESS;
  }
  if (args->socks_port) {
    ov->values.socks_port = args->socks_port;
    ov->fields |= CONFIG_OVERRIDE_SOCKS_PORT;
  }
  if (args->mng_port) {
    ov->values.admin_port = args->mng_port;
    ov->fields |= CONFIG_OVERRIDE_ADMIN_PORT;
  }

  usize n = 0;
  while (n < MAX_USERS && args->users[n].name != NULL) {
    strcpy(users[n].username, args->users[n].name);
    strcpy(users[n].password, args->users[n].pass);
    n++;
  }
  ov->users = users;
  ov->user_count = n;
  return true;
}

i32 main(i32 argc, char **argv) {
  i32 ret = 0;

  // Command line arguments (exits on invalid args, -h or -v)
  struct socks5args args;
  parse_args(argc, argv, &args);

  // Configuration: defaults -> config file (-f) -> command line overrides
  config_startup_options options;
  auth_user cli_users[MAX_USERS];
  if (!options_from_args(&args, cli_users, &options)) {
    fprintf(stderr, "invalid address: too long\n");
    return 1;
  }

  config_init();
  auth_init();
  config_startup_error error;
  config_startup_status status = config_startup_initialize(&options, &error);
  if (status != CONFIG_STARTUP_SUCCESS) {
    report_startup_error(status, &error);
    auth_shutdown();
    return 1;
  }

  // Selector initialization
  struct selector_init init = {
      .signal = SIGUSR1,
      .select_timeout = {.tv_sec = 1, .tv_nsec = 0},
  };
  selector_status ss = selector_init(&init);
  if (ss != SELECTOR_SUCCESS) {
    auth_shutdown();
    return 1;
  }

  fd_selector s = selector_new(FD_SETSIZE);
  if (!s) {
    selector_close();
    auth_shutdown();
    return 1;
  }

  // Socks5 server
  socks_server *srv = socks_init(s);
  if (!srv) {
    perror("could not start SOCKS listener");
    selector_destroy(s);
    selector_close();
    auth_shutdown();
    return 1;
  }
  config_finish_startup();

  // Run the server
  while (!exit_requested) {
    ss = selector_select(s);
    if (ss != SELECTOR_SUCCESS) {
      ret = 1;
      break;
    }
  }

  // Shutdown
  socks_shutdown(srv);
  selector_destroy(s);
  selector_close();
  auth_shutdown();
  return ret;
}
