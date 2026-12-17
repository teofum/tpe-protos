#ifndef CLIENT_UI_HEADER
#define CLIENT_UI_HEADER

/**
 * Client UI screens. This file has all the different client-specific UI widgets
 * and screens used by the application.
 * Generic UI components are defined in `ui.h` and implemented in `ui.c`.
 */

#include <stdbool.h>

#include <client_shared/client.h>
#include <client/state.h>
#include <client/ui.h>

/* -- Main entrypoint ------------------------------------------------------- */

void cui_main(client *cli, cs_client *cs);

/* -- UI screens ------------------------------------------------------------ */

bool cui_login(cs_login *l, bool *quit, bool active);

void cui_statusline(client *cli, cs_client *cs, bool active);

void cui_dashboard(client *cli, cs_client *cs);
void cui_stats(cs_stats *st);
void cui_stats_breakdown(cs_stats *st);
void cui_live_logs(client *cli, cs_client *cs);

void cui_logs(client *cli, cs_client *cs, bool active);

void cui_sessions(client *cli, cs_client *cs, bool active);

void cui_users(client *cli, cs_client *cs, bool active);

void cui_config(client *cli, cs_client *cs, bool active);

void cui_error_overlay(client *cli, cs_client *cs);

#endif
