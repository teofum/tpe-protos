#ifndef REQUEST_HEADER
#define REQUEST_HEADER

#include <client/client.h>
#include <shared/admin_config.h>

bool req_stats(client *cli);
bool req_get_config(client *cli, admin_config_key key);
bool req_set_config(client *cli, const admin_config_value *value);

#endif
