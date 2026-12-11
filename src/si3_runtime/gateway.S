/* SPDX-License-Identifier: MIT
 * Reconstructed offline ARM926 gateway. Saved TTBR masked per ARM926 TRM.
 */
.file "gateway.S"
.syntax unified
.arm
.text
.align 2
.global pnsg_enter
.type pnsg_enter,%function
pnsg_enter:
 push {r4-r11,lr}
 mrs r4,cpsr
 orr r1,r4,#0xc0
 msr cpsr_c,r1
 mov r5,sp
 mrc p15,0,r6,c2,c0,0
 bic r6,r6,#0x3f00
 bic r6,r6,#0xff
 mrc p15,0,r7,c3,c0,0
 mrc p15,0,r8,c1,c0,0
 ldr r9,=pnsg_config
 mov r10,#0
1: mrc p15,0,pc,c7,c14,3
 bne 1b
 mcr p15,0,r10,c7,c10,4
 mcr p15,0,r10,c7,c5,0
 bic r1,r8,#4
 bic r1,r1,#0x1000
 bic r1,r1,#0x300
 orr r1,r1,#0x200
 mcr p15,0,r1,c1,c0,0
 ldr r1,[r9,#4]
 mcr p15,0,r1,c2,c0,0
 mov r1,#1
 mcr p15,0,r1,c3,c0,0
 mcr p15,0,r10,c8,c7,0
 b 2f
2: ldr sp,[r9,#8]
 ldr r12,[r9,#12]
 blx r12
 mcr p15,0,r10,c7,c10,4
 mcr p15,0,r10,c7,c5,0
 mcr p15,0,r6,c2,c0,0
 mcr p15,0,r7,c3,c0,0
 mcr p15,0,r10,c8,c7,0
 mcr p15,0,r8,c1,c0,0
 b 3f
3: mov sp,r5
 msr cpsr_c,r4
 pop {r4-r11,pc}
.size pnsg_enter,.-pnsg_enter
.section .note.GNU-stack,"",%progbits
