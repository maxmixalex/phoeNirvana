/* SPDX-License-Identifier: MIT */
#include "cx64_fs_sync.h"
/* The standalone CX component build predates explicit memory profiles. */
#ifndef PN_GUEST_RAM_MIB
#define PN_GUEST_RAM_MIB 64
#endif
#define PNFS(name) pnfs_cx64_##name
#include "../guest_fs_sync.inc"
