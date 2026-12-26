/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX_CHARGE_EVENTS_H
#define PHOE_CX_CHARGE_EVENTS_H
#include <stdint.h>

struct cx_charge_actions {
    uint32_t event;  /* message for stock charge FSM, zero means none */
    uint32_t source; /* 0 through 4 or CX_PRESERVE_SOURCE */
    uint32_t stamp;  /* seconds if set_stamp */
    uint32_t set_stamp;
    uint32_t prepare; /* abstract power-owner requests, never GPIO bytes */
    uint32_t reinitialize;
};
#define CX_PRESERVE_SOURCE UINT32_MAX

/* Event IDs come from the stock publisher, including its one-based USB
 * numbering, not from the lower-level USB callbacks. No hardware access. */
int cx_charge_translate(uint32_t id, const void* payload, uint32_t bytes, uint32_t seconds,
                        int32_t aux6_mv, struct cx_charge_actions* out);
#endif
