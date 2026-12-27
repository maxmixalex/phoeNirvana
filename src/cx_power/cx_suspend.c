/* SPDX-License-Identifier: MIT */
#include "cx_capture_power.h"
#include "pn_cm_power_adapter.h"
extern struct pn_cm_power_state pn_cm_power_state;

/* Reuse the launcher's retained, read-only profile. Validate the whole
 * record on this actual unit before the first suspend and on every retry. */
int pn_cx_can_suspend(void) {
    const struct pn_platform_identity* p = (const void*)(0x10000000u + CX_POWER_ID_OFFSET);
    struct pn_cm_power_state* s = &pn_cm_power_state;
    if (!s->magic)
        return pn_cm_adapter_capture(s, p, CX_POWER_TAG, p->original_OS_signature);
    return s->phase == PN_CM_ADAPTER_READY && pn_platform_identity_valid(&s->identity) &&
           pn_power_product(s->identity.product) && s->identity.ram_profile_bytes == PN_POWER_RAM;
}
