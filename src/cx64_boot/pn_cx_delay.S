/* SPDX-License-Identifier: MIT
 * Keep two device shutdown delays in the scheduler tick domain. The Nucleus
 * task wait cannot suspend a timer HISR. In that context count reloads of
 * the same periodic SP804 channel that delivers IRQ19. No interrupt masks,
 * acknowledgements, deadlines or controller registers are changed.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_delay, pn_cx_delay_done, pn_cx_delay_stalled
.type pn_cx_delay,%function
pn_cx_delay:
    ldr ip,=pn_current_thread
    ldr ip,[ip]
    cmp ip,#0
    ldrne ip,[ip,#12]
    ldr r1,=0x48495352
    cmp ip,r1
    ldrne pc,=0x1042926c   /* Task sleep with the original tick count. */
    push {r4-r6,lr}
    cmp r0,#0
    beq pn_cx_delay_done
    ldr r1,=0x900d0000
    ldr r2,[r1,#8]
    and r2,r2,#0xc0
    cmp r2,#0xc0           /* Enabled and periodic. */
    bne pn_cx_delay_stalled
    ldr r2,[r1,#4]
    mov r4,r0
    mov r5,#0x400000       /* Absolute bound even on erratic counter input. */
    mov r6,#0x10000        /* Per-value stall bound. */
.Lpoll:
    subs r5,r5,#1
    beq pn_cx_delay_stalled
    ldr r3,[r1,#4]
    cmp r3,r2
    beq .Lsame
    mov r6,#0x10000
    mov r2,r3
    blo .Lpoll
    subs r4,r4,#1
    bne .Lpoll
pn_cx_delay_done:
    pop {r4-r6,pc}
.Lsame:
    subs r6,r6,#1
    bne .Lpoll
pn_cx_delay_stalled:
    mvn r0,#0
    pop {r4-r6,pc}
.ltorg
.size pn_cx_delay,.-pn_cx_delay
.section .note.GNU-stack,"",%progbits
