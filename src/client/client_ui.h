#ifndef CLIENT_UI_HEADER
#define CLIENT_UI_HEADER

/**
 * Client UI screens. This file has all the different client-specific UI widgets
 * and screens used by the application.
 * Generic UI components are defined in `ui.h` and implemented in `ui.c`.
 */

#include <stdbool.h>

#include <client/client.h>
#include <client/state.h>
#include <client/ui.h>

/* -- Main entrypoint ------------------------------------------------------- */

void cui_main(client *cli, cs_client *cs);

/* -- UI screens ------------------------------------------------------------ */

bool cui_login(cs_login *l, bool *quit, bool active);

void cui_statusline(client *cli, cs_client *cs);

void cui_dashboard(cs_client *cs);
void cui_stats(cs_stats *l);
void cui_stats_breakdown(cs_stats *l);

void cui_sessions(client *cli, cs_sessions *s);

void cui_users();

void cui_config();

/* -- Panel lifecycle ------------------------------------------------------- */

void cui_dashboard_enter(client *cli, cs_client *cs);
void cui_dashboard_leave(client *cli, cs_client *cs);
void cui_sessions_enter(client *cli, cs_client *cs);
void cui_sessions_leave(client *cli, cs_client *cs);
void cui_users_enter(client *cli, cs_client *cs);
void cui_users_leave(client *cli, cs_client *cs);
void cui_config_enter(client *cli, cs_client *cs);
void cui_config_leave(client *cli, cs_client *cs);

void cui_error_overlay(client *cli, cs_client *cs);

#endif
