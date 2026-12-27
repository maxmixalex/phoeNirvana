/* SPDX-License-Identifier: MIT */
#include "cm24_inner_return.h"
#ifdef PN_NEST_RUNTIME
#include "pn_nest_native_cm24.h"
#include "pn_nest.h"
#endif
#define PNRET_OUTER_ENTRY 0x116c3000u
#define PNRET(name) pnret_cm24_##name
#define PNLOG(name) pnlog_cm24_##name
#define PNFS(name) pnfs_cm24_##name
#define PNNS(name) pnns_cm24_##name
#include "guest_inner_return.inc"
