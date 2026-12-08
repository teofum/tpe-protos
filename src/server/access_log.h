#pragma once

#include <server/log_record.h>
#include <server/log_store.h>

log_store_status access_log_init();
log_store_status access_log_append(log_record *rec);
log_store_status access_log_flush();
void access_log_shutdown();
