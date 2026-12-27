/* SPDX-License-Identifier: MIT
 * First-generation USB power provider for the guest's Get/Set USB state ABI.
 * The PMU bit groups, state numbers and ordering match the CM provider and
 * the existing quiesce owner. Neither controller is an always-on peripheral.
 * No PHY, VBUS, charger-current or connector GPIO writes belong here.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_usb_power_state
.type pn_usb_power_state,%function
pn_usb_power_state:
    cmp r0,#1
    movhi r0,#255
    bxhi lr
    mov r2,#4
    lsl r2,r2,r0
    ldr r1,=0x900b0000
    mrs ip,cpsr
    orr r3,ip,#0xc0
    msr cpsr_c,r3
    ldr r3,[r1,#0x20]
    ldr r0,[r1,#0x18]
    ldr r1,[r1,#0x28]
    msr cpsr_c,ip
    /* Return ACTIVE only when all three gates and READY agree. */
    tst r0,r2,lsl #3
    bne .Lgated
    orr r0,r2,r2,lsl #8
    tst r3,r0
    bne .Lunknown
    tst r1,r2
    movne r0,#0
    bxne lr
.Lunknown:
    mov r0,#255
    bx lr
.Lgated:
    tst r3,r2,lsl #8
    beq .Lunknown
    tst r3,r2
    moveq r0,#1
    movne r0,#2
    bx lr
.size pn_usb_power_state,.-pn_usb_power_state
.ltorg

.org 0x90
.global pn_usb_power_set
.type pn_usb_power_set,%function
pn_usb_power_set:
    cmp r0,#1
    cmpls r1,#2
    mvnhi r0,#21
    bxhi lr
    push {r4-r8,lr}
    ldr r4,=0x900b0000
    mov r5,#4
    lsl r5,r5,r0
    mrs r6,cpsr
    orr r0,r6,#0xc0
    msr cpsr_c,r0
    ldr r7,[r4,#0x20]
    cmp r1,#0
    bne .Lshutdown
    /* Request power, wait for READY, then open core and peripheral bus.
     * This ordering also works when the stock OS left a port fully off. */
    bic r0,r7,r5
    str r0,[r4,#0x20]
    mcr p15,0,r0,c7,c10,4
    ldr r8,=2000000             /* same ceiling as stock handoff */
.Lwait:
    ldr r0,[r4,#0x28]
    tst r0,r5
    bne .Lready
    subs r8,r8,#1
    bne .Lwait
    str r7,[r4,#0x20]
    mvn r0,#109
    b .Lreturn
.Lready:
    ldr r0,[r4,#0x20]
    bic r0,r0,r5,lsl #8
    str r0,[r4,#0x20]
    mcr p15,0,r0,c7,c10,4
    ldr r0,[r4,#0x18]
    bic r0,r0,r5,lsl #3
    str r0,[r4,#0x18]
    b .Lok
.Lshutdown:
    ldr r0,[r4,#0x18]
    orr r0,r0,r5,lsl #3
    str r0,[r4,#0x18]
    mcr p15,0,r0,c7,c10,4
    orr r7,r7,r5,lsl #8
    str r7,[r4,#0x20]
    mcr p15,0,r7,c7,c10,4
    cmp r1,#2
    orreq r7,r7,r5
    streq r7,[r4,#0x20]
.Lok:
    mov r0,#0
.Lreturn:
    mcr p15,0,r0,c7,c10,4
    msr cpsr_c,r6
    pop {r4-r8,pc}
.size pn_usb_power_set,.-pn_usb_power_set
.ltorg

/* The guest discards a failed primary open and later accesses an unpowered
 * TDI block. Report only a real B0 power timeout, never cable absence. The
 * normal diagnostic hook records PMU READY in B and renders error 5470. */
.org 0x160
.global pn_usb_primary_init
.type pn_usb_primary_init,%function
pn_usb_primary_init:
    bl 0x109e2398
    cmn r0,#110
    bne 0x10489d44
    mrs ip,cpsr
    orr ip,ip,#0xc0
    msr cpsr_c,ip
    ldr r3,=0x900b0028
    ldr r3,[r3]
    mov r0,#0x70
    ldr r1,=0x55534230
    bl 0x103a26e4
    b .
.size pn_usb_primary_init,.-pn_usb_primary_init
.ltorg
.section .note.GNU-stack,"",%progbits
