/* SPDX-License-Identifier: MIT
 * Relocated first-generation CX standby. DRAM is in self-refresh and
 * the MMU is off at WFI. Use only the already loaded PMU base (r3),
 * SRAM-local branches and registers. Never call a C handler here.
 */
.syntax unified
.arm
.cpu arm926ej-s
.section .rodata.leaf,"a",%progbits
.balign 4
.global pn_cm_power_leaf
.type pn_cm_power_leaf,%object
pn_cm_power_leaf:
    .incbin "cx_suspend_leaf.bin",0,0x8c
    /* The stock r2 load is dead on the standby path. Bound the number
     * of empty returns in case an interrupt cannot be acknowledged. */
    mov r2,#4
    .incbin "cx_suspend_leaf.bin",0x90,0x0c
.Lstandby:
    /* Write the standby command, WFI, then the original four NOPs. */
    .incbin "cx_suspend_leaf.bin",0x9c,0x20
    b .Lreturned
.Lrestore:
    .incbin "cx_suspend_leaf.bin",0xc0

.Lreturned:
    /* An interrupt can end WFI without a wake source. Check immediately
     * while a short tap is still down, before Boot1 clears IRQ status. */
    bl .Lon
    bne .Lresume
    subs r2,r2,#1
    beq .Lresume
    /* Same W1C as the stock exit. Do not clear the wake latches at +8.
     * Cover an ON arriving during the acknowledgement before rearming. */
    mov r1,#0x3f
    str r1,[r3,#0x14]
    mcr p15,0,r0,c7,c10,4
    bl .Lon
    beq .Lstandby
.Lresume:
    ldr r1,[r6,#0x14]       /* displaced GPIO read */
    b .Lrestore

.Lon:
    ldr r1,[r3,#0x28]
    tst r1,#0x10            /* active-low physical ON */
    moveq r1,#0x20
    ldrne r1,[r3,#8]        /* a released tap can still be latched */
    tst r1,#0x2000
    tsteq r1,#0x20
    bx lr
    .org PN_CX_LEAF_BYTES
.size pn_cm_power_leaf,.-pn_cm_power_leaf
.section .note.GNU-stack,"",%progbits
