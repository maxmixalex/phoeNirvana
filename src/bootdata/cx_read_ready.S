/* SPDX-License-Identifier: MIT
 * CM24 current-page NAND completion contract, ARM926 AAPCS leaf.
 *
 * The caller has already issued READ 00/30.  Do not use the controller's
 * edge-latched raw interrupt as proof that this page is ready.  Samsung
 * K9F1G08Q0A/U0A defines READ status bit 6; READ bit 0 is not a result.
 * After STATUS, READ0 must restore the array stream before the caller's
 * existing DATA32 copy.  No array request, timer write, RESET or write is
 * added.  Program/erase paths do not call this helper.
 *
 * Timer 900D0024 is the native 6.4 16-bit, free-running 32768-Hz downcounter.
 * Its native initializer writes load FFFF/control80.  Reject a different
 * enable/width/prescale/mode configuration; ignore the interrupt-enable bit.
 * Wait two tick crossings before STATUS (at least one complete 30.5-us tick,
 * covering the specified tWB <=100ns and tR <=25us).  Stop at elapsed657
 * crossings: >=20ms even at the least favorable initial tick phase.
 * The original active FIM DCL timeout is two 10-ms OS ticks.  IRQ-driven
 * OS ticks cannot be used here because the outer owned handler masks IRQ.
 *
 * A separate 2,000,000-iteration budget applies to *unchanged* timer values;
 * every observed tick resets it.  It is not a conversion from loops to time.
 * A stopped/gated timer fails closed, including when the chip says ready.
 * r0=0 on success, -1 on failure.  r0-r3/ip/flags are scratch.  Preserve
 * r4-r11, SP, LR and CPSR control bits; no stack or mutable storage is used.
 */
.syntax unified
.arm
.cpu arm926ej-s
.section .text.cm24_read_protocol,"ax",%progbits
.balign 4
.global pn24_read_ready
.type pn24_read_ready,%function
pn24_read_ready:
    mcr p15, 0, r0, c7, c10, 4
    ldr r1, .Ltimer
    ldr r3, [r1, #4]
    and r3, r3, #0xcf
    cmp r3, #0x80
    bne .Lfail
    ldr r0, [r1]
    ldr r2, .Lstall_budget
    mov r3, #0
.Lsettle:
    ldr ip, [r1]
    sub ip, r0, ip
    mov ip, ip, lsl #16
    mov ip, ip, lsr #16
    cmp ip, r3
    movne r3, ip
    ldrne r2, .Lstall_budget
    subs r2, r2, #1
    beq .Lfail
    cmp r3, #2
    blo .Lsettle
    cmp r3, #656
    bhi .Lfail
    ldr ip, .Lstatus
    mov r3, #0
    str r3, [ip]
    mcr p15, 0, r3, c7, c10, 4
.Lpoll:
    ldr ip, [r1]
    sub ip, r0, ip
    mov ip, ip, lsl #16
    mov ip, ip, lsr #16
    cmp ip, r3
    movne r3, ip
    ldrne r2, .Lstall_budget
    subs r2, r2, #1
    beq .Lfail
    cmp r3, #656
    bhi .Lfail
    ldr ip, .Ldata
    ldr ip, [ip]
    tst ip, #0x40
    beq .Lpoll
    mov r0, #0
    mov ip, #0x81000000
    str r0, [ip]
    mcr p15, 0, r0, c7, c10, 4
    bx lr
.Lfail:
    mvn r0, #0
    bx lr
.size pn24_read_ready, .-pn24_read_ready
.Ltimer: .word 0x900d0024
.Lstatus: .word 0x81000380
.Ldata: .word 0x81280000
.Lstall_budget: .word 2000000

.section .note.GNU-stack,"",%progbits
