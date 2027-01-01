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
/* The guest display timer can arm VCOMP again even after unmount.
 * Retain every request until the terminal handoff, including questions,
 * a canceled document close and the direct stock restart. */
.global pn_display_request
.type pn_display_request, %function
pn_display_request:
    ldr ip, =PN_SWITCH_REQUEST
    ldr ip, [ip]
    cmp ip, #PN_RETIRING
    bxhs lr
    mov r3, #0xc0000000
    b pn_display_continue
.size pn_display_request, .-pn_display_request
.section .note.GNU-stack,"",%progbits
