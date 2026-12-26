/* SPDX-License-Identifier: MIT
 * Return the selected CX clock in Hz. Read the applied PLL word once, never
 * the requested setting. No write to clock, power or watchdog registers.
 * The guest supplies its regular unsigned divide helper.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_clock
.type pn_cx_clock, %function
pn_cx_clock:
    ldr r3, =0x900b0024
    ldr r3, [r3]
    mov ip, r0
    tst r3, #0x100
    ldr r0, =6000000
    bne .Lcrystal
    mov r2, r3, lsr #15
    and r2, r2, #63
    mul r0, r2, r0
    ands r1, r3, #254
    moveq r1, #2
    mov r2, r3, lsr #12
    and r2, r2, #7
    add r2, r2, #1
    b .Lselect
.Lcrystal:
    mov r0, r0, lsl #3
    mov r1, r3, lsr #30
    mov r2, #1
    mov r1, r2, lsl r1
    mov r2, #2
.Lselect:
    cmp ip, #4
    bxeq lr
    cmp ip, #1
    beq pn_clock_div
    mul r1, r2, r1
    cmp ip, #3
    moveq r1, r1, lsl #1
    beq pn_clock_div
    cmp ip, #2
    beq pn_clock_div
    mov r0, #0
    bx lr
.ltorg
.size pn_cx_clock, .-pn_cx_clock
.section .note.GNU-stack,"",%progbits
