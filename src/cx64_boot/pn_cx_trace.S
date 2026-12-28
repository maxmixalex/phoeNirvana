/* SPDX-License-Identifier: MIT
 * CX guest overlay. Preserve the original flags, arguments and
 * return address, including at the guest's common error dispatch. Use
 * private scratch in the splash reservation, never the abort stack for C.
 */
#include "pn_stage_record.h"
.syntax unified
.arm
.cpu arm926ej-s
.text
.macro observe stage
    push {r0-r4, ip, lr}
    mrs r4, cpsr
    orr ip, r4, #0xc0
    msr cpsr_c, ip
    push {r4}
    mov r4, sp
    ldr sp, =0x116cdff0
    mov r1, r4              /* saved CPSR, r0-r4, ip, lr */
    mov r2, #0
    .if \stage == PN_STAGE_RUNTIME_NATIVE_ERROR
        and r3, ip, #31
        cmp r3, #0x17
        bne .Lobserved
        mrs r2, spsr
        mov r3, #0
        cmp r0, #11
        bne .Lobserved
        /* LR_abt points at the bad target + 4. Preserve the caller's LR
         * too. Never use the interrupted stack, or unmask either IRQ. */
        and r0, r2, #31
        cmp r0, #0x10
        moveq r0, #0x1f
        cmp r0, #0x1f
        cmpne r0, #0x13
        cmpne r0, #0x12
        bne .Lobserved
        orr r0, r0, #0xc0
        msr cpsr_c, r0
        mov r3, lr
        msr cpsr_c, ip
.Lobserved:
    .endif
    mov r0, #\stage
    bl pn_cx_observe
    mov sp, r4
    pop {r4}
    msr cpsr_cf, r4
    pop {r0-r4, ip, lr}
.endm

/* The two hot hooks retire after their first event or the UI phase.
 * IP is the AAPCS scratch register at these function entries. */
.macro once name, stage, op, resume
.global \name
\name:
    ldr ip, 1f
    cmp ip, #0
    bne 2f
    mov ip, #1
    str ip, 1f
    observe \stage
2:  \op
    ldr pc, =\resume
1:  .word 0
.endm

.global pn_cx_start
pn_cx_start:
    observe PN_STAGE_GUEST_START
    mov r0, #0
    ldr pc, =0x10429ee0

once pn_cx_watch, PN_STAGE_GUEST_WATCH, "push {r4, lr}", 0x10337ec8
once pn_cx_io, PN_STAGE_GUEST_IO, "push {r0-r2, r4-r11, lr}", 0x11538914

.global pn_cx_mount
pn_cx_mount:
    observe PN_STAGE_GUEST_MOUNT
    /* Drawing must not consume the guest filesystem arguments. */
    push {r0-r3}
    ldr ip, =0x116c9000
    blx ip
    pop {r0-r3}
    blx r3
    observe PN_STAGE_GUEST_MOUNT_RETURN
    ldr pc, =0x116e0954

.global pn_cx_failure
pn_cx_failure:
    observe PN_STAGE_RUNTIME_FS_FAILURE
    ldr r4, =0x116e8a80
    ldr pc, =0x116e08a8

.global pn_cx_native_error
pn_cx_native_error:
    observe PN_STAGE_RUNTIME_NATIVE_ERROR
    mov ip, sp
    ldr pc, =0x103a26e8

.global pn_cx_tick
pn_cx_tick:
    push {r4-r10, lr}
    ldr r4, =0x116e8a80
    ldr r4, [r4, #4]
    ldr ip, .Lprevious
    cmp r4, ip
    bne .Lsample
    cmp r4, #1
    bne .Ldocuments
    /* Show a slow mount even if a reset loses Fastboot RAM. */
    ldr ip, =0x1153b5fc
    ldr ip, [ip]
    ldr r5, .Lrenewals
    cmp ip, r5
    strne ip, .Lrenewals
    bne .Lsample
    ldr ip, =0x1153b5f8
    ldr ip, [ip]
    and ip, ip, #31
    cmp ip, #1
    bne .Lresume
.Lsample:
    str r4, .Lprevious
    observe PN_STAGE_GUEST_WINDOW
.Lresume:
    pop {r4-r10, lr}
    ldr pc, =0x116c9004
.Lprevious:
    .word 0
.Lrenewals:
    .word 0
.ltorg

/* These services must remain available after the splash timer retires. */
#define PN_GPIO_MAP 0x10beff8c
#define PN_SYNC_DELTA 0x308
#define PN_SYNC_RAM 0x04000000
#include "../compat/pn_guest_gpio.inc"
#include "../compat/pn_guest_usb_sync.inc"
/* Like the CM document callback, keep a bounded sample of completed I/O.
 * pn_cx_tick is also called by the display. Repeated frames with the same
 * count must not update the retained slot or renew the watchdog. */
.section .pn_doc_samples,"ax",%progbits
.align 2
.Ldocuments:
    cmp r4, #5
    bne .Lresume
    ldr r5, =0x1153b088     /* pnsg_calls */
    ldr r5, [r5]
    lsr r5, r5, #5
    ldr ip, .Lbucket
    cmp r5, ip
    beq .Lresume
    str r5, .Lbucket
    b .Lsample
.Lbucket:
    .word 0
.ltorg
.section .note.GNU-stack,"",%progbits
