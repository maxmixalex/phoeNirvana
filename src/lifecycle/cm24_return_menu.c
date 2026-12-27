/* SPDX-License-Identifier: MIT */
#include "native_return.h"
#include "cm24_fs_sync.h"
#include "cm24_log_pause.h"
#define PNRET_MODULE_METADATA
#define PNRET_COMPACT_MENU
#ifdef PN_NEST_RUNTIME
#define PNRET_MENU_NEST 0x116fe000u
#endif
#define PNRET_INNER_ENTRY 0x116ca000u
#define PNRET(name) pnret_cm24_##name
#define PNFS(name) pnfs_cm24_##name
#define PNLOG(name) pnlog_cm24_##name
#include "guest_return_menu.inc"
