/* SPDX-License-Identifier: MIT
 * Do not write the CM-only fastboot journal on a CX. Recoverable failures
 * are displayed by the original desktop after it owns the disk again. */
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
