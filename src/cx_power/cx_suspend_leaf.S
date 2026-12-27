/* SPDX-License-Identifier: MIT
 * Relocated first-generation CX standby. DRAM is in self-refresh and
 * the MMU is off at WFI. Use only SRAM-local branches, registers and
 * the two live controllers. Never call a C handler here.
 */
.syntax unified
.arm
.cpu arm926ej-s
.section .rodata.leaf,"a",%progbits
.balign 4
.global pn_cm_power_leaf
.type pn_cm_power_leaf,%object
pn_cm_power_leaf:
    .incbin "cx_suspend_leaf.bin",0,0x9c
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
    mov r2,#0xdc000000      /* masked VIC IRQ status. Only PMU is armed. */
    bl .Lack
    beq .Lrecheck
    /* IRQ15 remained high after W1C. Reset the separate ON interrupt
     * gate once, keeping the independent ON wake latches enabled.
     * Never busy-loop on a stuck level or leave the ON route disabled. */
    str r0,[r3,#0x10]       /* r0 is zero from the stock WFI sequence */
    bl .Lack
    mov r1,#1
    str r1,[r3,#0x10]
    mcr p15,0,r0,c7,c10,4
    ldr r1,[r2]
    tst r1,#0x8000
    bne .Lresume            /* still asserted, WFI cannot block */
.Lrecheck:
    /* Check for an ON edge during acknowledge before sleeping again.
     * No counter: a periodic source can repeat without waking the UI. */
    bl .Lon
    beq .Lstandby
.Lresume:
    ldr r1,[r6,#0x14]       /* displaced GPIO read */
    b .Lrestore

.Lack:
    mov r1,#0x3f            /* stock W1C, never clear wake latches at +8 */
    str r1,[r3,#0x14]
    mcr p15,0,r0,c7,c10,4
    ldr r1,[r2]
    tst r1,#0x8000
    bx lr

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
