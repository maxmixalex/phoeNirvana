/* SPDX-License-Identifier: MIT */
#include "cm24_outer_return.h"
#include "cm24_inner_return.h"
/* The detached CM coordinator owns its receipt in its own segment. */
#define PNRET_POINTER_OK(p, n) ((p) != 0)
#define PNRET(name) pnret_cm24_##name
#include "guest_outer_return.inc"
