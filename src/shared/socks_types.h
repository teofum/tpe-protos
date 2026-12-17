#ifndef SOCKS_TYPES_HEADER
#define SOCKS_TYPES_HEADER

#define SOCKS_FQDN_CAPACITY 256u

typedef enum {
  S5ADDR_IPV4 = 0x01,
  S5ADDR_DNAME = 0x03,
  S5ADDR_IPV6 = 0x04,
} socks_address_type;

typedef enum {
  S5R_SUCCESS = 0x00,
  S5R_SERVFAIL = 0x01,
  S5R_CONN_NOT_ALLOWED = 0x02,
  S5R_UNREACHABLE_NETWORK = 0x03,
  S5R_UNREACHABLE_HOST = 0x04,
  S5R_CONN_REFUSED = 0x05,
  S5R_TTL_EXPIRED = 0x06,
  S5R_BAD_COMMAND = 0x07,
  S5R_BAD_ATYPE = 0x08,
  N_SOCKS_STATUSES,
} socks_status;

extern const char *socks_status_name[N_SOCKS_STATUSES];
extern const char *socks_address_type_name[];

#endif
