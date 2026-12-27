/* SPDX-License-Identifier: MIT */
#include "native_return.h"
#include "cx64_fs_sync.h"
#include "cx64_log_pause.h"
#define PNRET_TRACK_CLOSE
#ifdef PN_CX_NEST_ENTRY
#define PNRET_MENU_NEST PN_CX_NEST_ENTRY
#endif
#ifdef PN_CX_UI_PAGE
#define PNRET_PRODUCT_UI
#endif
#define PNRET_INNER_ENTRY 0x12224000u
#define PNRET(name) pnret_cx64_##name
#define PNFS(name) pnfs_cx64_##name
#define PNLOG(name) pnlog_cx64_##name
#include "../guest_return_menu.inc"
