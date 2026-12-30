/* SPDX-License-Identifier: MIT
 * Match both IRQ/FIQ bits against the lifecycle state in the linked
 * outer context check. The caller still checks the SVC/System mode,
 * all task and mount fields and the logger. Never write CPSR control. */
#include "switch_bindings.h"

.syntax unified
.arm
.text
.global pn_outer_mode
.type pn_outer_mode, %function
pn_outer_mode:
    mrs r2, cpsr
    ldr ip, =PN_SWITCH_REQUEST
    ldr ip, [ip]
    cmp ip, #PN_RETIRING
    /* The existing AND/TST rejects any nonzero mismatch. */
    eoreq r2, r2, #0xc0
    b pn_context_test
.size pn_outer_mode, .-pn_outer_mode
.section .note.GNU-stack,"",%progbits
