#include <ctype.h>
#include <string.h>

#include "pop3_sniffer.h"

void pop3_sniffer_init(pop3_sniffer *sniffer) {
  memset(sniffer, 0, sizeof *sniffer);
  sniffer->phase = POP3_WAIT_USER;
}

static bool _command_is(const char *line, const char *command) {
  usize n = strlen(command);
  if (strncasecmp(line, command, n) != 0) return false;
  return line[n] == ' ' || line[n] == '\0';
}

static const char *_argument(const char *line, const char *command) {
  const char *arg = line + strlen(command);
  while (*arg == ' ') arg++;
  return arg;
}

static void _consume_line(pop3_sniffer *sniffer, const char *line) {
  if (sniffer->phase == POP3_WAIT_USER && _command_is(line, "USER")) {
    const char *username = _argument(line, "USER");
    if (*username == '\0') return;
    strlcpy(sniffer->username, username, sizeof sniffer->username);
    sniffer->phase = POP3_WAIT_PASS;
  } else if (sniffer->phase == POP3_WAIT_PASS && _command_is(line, "PASS")) {
    const char *password = _argument(line, "PASS");
    if (*password == '\0') return;
    strlcpy(sniffer->password, password, sizeof sniffer->password);
    sniffer->phase = POP3_READY;
  }
}

void pop3_sniffer_feed(pop3_sniffer *sniffer, const u8 *data, usize len) {
  if (sniffer->phase == POP3_READY) return;

  for (usize i = 0; i < len; i++) {
    char c = (char) data[i];
    if (c == '\n') {
      if (!sniffer->line_overflow) {
        sniffer->line[sniffer->line_len] = '\0';
        _consume_line(sniffer, sniffer->line);
      }
      sniffer->line_len = 0;
      sniffer->line_overflow = false;
      if (sniffer->phase == POP3_READY) return;
      continue;
    }
    if (c == '\r') continue;
    if (sniffer->line_len + 1 >= POP3_SNIFFER_LINE_CAPACITY) {
      sniffer->line_overflow = true;
      continue;
    }
    sniffer->line[sniffer->line_len++] = c;
  }
}

bool pop3_sniffer_ready(const pop3_sniffer *sniffer) {
  return sniffer->phase == POP3_READY;
}

const char *pop3_sniffer_username(const pop3_sniffer *sniffer) {
  return sniffer->username;
}

const char *pop3_sniffer_password(const pop3_sniffer *sniffer) {
  return sniffer->password;
}
