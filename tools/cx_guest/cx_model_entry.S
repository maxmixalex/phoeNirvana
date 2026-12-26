/* SPDX-License-Identifier: MIT
 * MODEL ONLY. Start the bare CX model with the observed 64 MiB geometry
 * and a live HW-W PL111, as the original boot stages would leave them.
 * Never compile this with the handheld launcher, which inherits live state.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global start
start:
    ldr r1, =0x8fff0000
    ldr r2, =0x18012
    str r2, [r1, #12]
    mov r2, #0
    str r2, [r1, #4]
    mov r1, #0xc0000000
    ldr r2, =0x2632014c
    str r2, [r1]
    ldr r2, =0x0402093f
    str r2, [r1, #4]
    ldr r2, =0x00ef7800
    str r2, [r1, #8]
    mov r2, #0
    str r2, [r1, #12]
    ldr r2, =0x13fb5000
    str r2, [r1, #16]
    str r2, [r1, #20]
    ldr r2, =0x92d
    str r2, [r1, #24]
    mov r1, #0
    mov r2, #0
    mov pc, #0x10000000
.ltorg
.section .note.GNU-stack,"",%progbits
