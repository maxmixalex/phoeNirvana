/* SPDX-License-Identifier: MIT */
#include "cx64_namespace.h"
#ifndef PN_GUEST_RAM_MIB
#define PN_GUEST_RAM_MIB 64
#endif
#define PNNS(name) pnns_cx64_##name
#define PNNS_FORCE_PREEMPT 1
#include "../../save_service/guest_namespace.inc"
