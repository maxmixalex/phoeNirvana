/* SPDX-License-Identifier: MIT */
#include "cm24_namespace.h"
#ifdef PNNS_RECURSIVE_QUEUE
#include "cm24_namespace_queue.h"
#endif
#ifdef PNFT_TEMP_OWNER
#include "cm24_temp_owner.h"
#endif
#define PNNS(name) pnns_cm24_##name
#define PNNS_FORCE_PREEMPT 0
#include "guest_namespace.inc"
