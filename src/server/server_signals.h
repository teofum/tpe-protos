#ifndef SERVER_SIGNALS_HEADER
#define SERVER_SIGNALS_HEADER

#include <stdbool.h>

void server_signals_install();
bool server_signals_exit_requested();

#endif
