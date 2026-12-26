/* SPDX-License-Identifier: MIT
 * Embedded RTOS timer objects have one intrusive node each. Reject a second
 * creation on the same still-running object before the unchecked constructor
 * can clear its links. The live deadline and callback must remain unchanged.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_timer_create
.type pn_cx_timer_create,%function
pn_cx_timer_create:
    push {r4-r8,lr}
    ldr r4,[r0,#12]
    ldr ip,=0x54494d45
    cmp r4,ip
    ldrbeq r4,[r0,#0x20]
    cmpeq r4,#1
    ldreq r4,[r0,#0x38]
    cmpeq r4,r0
    bne .Lnew
    mvn r0,#0x22       /* same active-object error as the native reset API */
    pop {r4-r8,pc}
.Lnew:
    ldr pc,=0x103a7b28
.ltorg
.size pn_cx_timer_create,.-pn_cx_timer_create
.section .note.GNU-stack,"",%progbits
