/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_NATIVE_BATTERY_H
#define PHOE_CM24_NATIVE_BATTERY_H
#include <stdint.h>
enum pncm_power_state { PNCM_POWER_UNKNOWN,PNCM_POWER_NORMAL,PNCM_POWER_LOW,
    PNCM_POWER_CRITICAL,PNCM_POWER_BUSY };
struct pncm_power_sample {
    uint32_t attempts,state,raw,millivolts,conversions_before,conversions_after;
    int32_t dispatch_status,operation_status,semaphore_status;
};
extern volatile struct pncm_power_sample pncm_power_last;
/* Exact CM24 native driver, synchronous fresh read, no cached permission.
 * Compile/link only under the explicitly qualified optional Nest adapter. */
int pnnest_cm24_power_poll(void);
/* A storage policy over a successful original native calibrated sample.
 * No capacity percentage or charging assertion is derived. */
enum pncm_power_state pncm_power_classify(uint32_t millivolts,uint32_t raw,
    uint32_t native_low_flag,uint32_t filter_count,uint32_t native_index);
#endif
