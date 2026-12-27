/* SPDX-License-Identifier: MIT */
#include "cx64_inner_return.h"
#ifdef PN_CX_NEST_ENTRY
#define PNRET_NEST_DISPATCH PN_CX_NEST_ENTRY
#endif
#define PNRET_OUTER_ENTRY 0x12221000u
#ifndef PN_GUEST_RAM_MIB
#define PN_GUEST_RAM_MIB 64
#endif
#define PNRET(name) pnret_cx64_##name
#define PNLOG(name) pnlog_cx64_##name
#define PNFS(name) pnfs_cx64_##name
#define PNNS(name) pnns_cx64_##name
#include "../guest_inner_return.inc"
