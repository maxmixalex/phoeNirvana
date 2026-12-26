/* SPDX-License-Identifier: MIT
 * Only linked into the reversible CX desktop preflight. The SRAM loader
 * starts the shared journal after switching to physical addressing. */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_stage_note
.global pn_stage_failure
.type pn_stage_note,%function
.type pn_stage_failure,%function
pn_stage_note:
pn_stage_failure:
    bx lr
.section .note.GNU-stack,"",%progbits
