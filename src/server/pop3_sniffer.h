#ifndef POP3_SNIFFER_HEADER
#define POP3_SNIFFER_HEADER

#include <stdbool.h>

#include <shared/types.h>

#define POP3_PORT 110u
#define POP3_SNIFFER_FIELD_CAPACITY 256u
#define POP3_SNIFFER_LINE_CAPACITY 512u

typedef enum {
  POP3_WAIT_USER,
  POP3_WAIT_PASS,
  POP3_READY,
} pop3_sniffer_phase;

typedef struct {
  pop3_sniffer_phase phase;
  usize line_len;
  bool line_overflow;
  char line[POP3_SNIFFER_LINE_CAPACITY];
  char username[POP3_SNIFFER_FIELD_CAPACITY];
  char password[POP3_SNIFFER_FIELD_CAPACITY];
} pop3_sniffer;

void pop3_sniffer_init(pop3_sniffer *sniffer);

// Consumes bytes sent from the POP3 client to the server.
/** Returns the bytes consumed. Stops right after the line that completes a
 * USER/PASS pair, so the caller can read it, init again and feed the rest. */
usize pop3_sniffer_feed(pop3_sniffer *sniffer, const u8 *data, usize len);

bool pop3_sniffer_ready(const pop3_sniffer *sniffer);

const char *pop3_sniffer_username(const pop3_sniffer *sniffer);
const char *pop3_sniffer_password(const pop3_sniffer *sniffer);

#endif
