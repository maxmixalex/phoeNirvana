/* SPDX-License-Identifier: MIT */
#include "cx64_outer_return.h"
#include "cx64_inner_return.h"
/* The CX close entry can receive a pointer from the calling module. */
#define PNRET_POINTER_OK(p, n) ram((uint32_t)(uintptr_t)(p), (n))
#ifndef PN_GUEST_RAM_MIB
#define PN_GUEST_RAM_MIB 64
#endif
#define PNRET(name) pnret_cx64_##name
#include "../guest_outer_return.inc"
