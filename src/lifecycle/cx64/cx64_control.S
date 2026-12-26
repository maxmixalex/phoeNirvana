/* SPDX-License-Identifier: MIT
 * 6.4.0.74 non-CAS Settings builder, original two-instruction prologue.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pnret_original_settings
.type pnret_original_settings,%function
pnret_original_settings:
    push {r4-r11,lr}
    sub sp,sp,#12
    ldr pc,=0x109d9b14
.ltorg
.size pnret_original_settings,.-pnret_original_settings
.section .note.GNU-stack,"",%progbits
