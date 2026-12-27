/* SPDX-License-Identifier: MIT
 * Called once from the CX guest's large pool initializer. No native
 * display buffers or user allocations exist at this point. Reserve the
 * physical scanout before the old decoder surface becomes heap memory.
 */
#include "pn_cx_surface.h"
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_surface
.type pn_cx_surface,%function
pn_cx_surface:
    push {r0-r9,lr}
    mrs r9,cpsr
    orr r1,r9,#0xc0
    msr cpsr_c,r1
    ldr r0,=PN_CX_FRONT_BASE
    mrc p15,0,r1,c2,c0,0
    lsr r1,r1,#14
    lsl r1,r1,#14
    add r1,r1,r0,lsr #18
    bic r1,r1,#3
    ldr r2,[r1]
    ldr r3,=0x11400c1e
    cmp r2,r3
    bne 5f

    /* Use the original WB section permissions for BSS, the log pool,
     * our code and the table. Only the 50 LCD pages use write-through.
     * Direct app writes reach the panel while normal refresh can read
     * adjacent pixels in one cache line (ARM926 C/B = 1/0).
     * 64 KiB pages cover the first 768 KiB to keep TLB pressure low. */
    ldr r2,=PN_CX_FRONT_TABLE
    ldr r3,=0x11400ffd
    mov r4,#12
1:  .rept 16
    str r3,[r2],#4
    .endr
    add r3,r3,#65536
    subs r4,r4,#1
    bne 1b
    ldr r3,=0x114c0ffe
    mov r4,#64
2:  cmp r4,#52
    biceq r3,r3,#4
    cmp r4,#2
    orreq r3,r3,#4
    str r3,[r2],#4
    add r3,r3,#4096
    subs r4,r4,#1
    bne 2b
    ldr r4,=PN_CX_FRONT_TABLE
    mov r3,r0
    /* Do not let a dirty cached zero from boot reappear over a new frame. */
3:  mcr p15,0,r3,c7,c14,1
    add r3,r3,#32
    cmp r3,r2
    blo 3b
    mov r3,#0
    mcr p15,0,r3,c7,c10,4
    orr r4,r4,#0x11
    str r4,[r1]
    bic r1,r1,#31
    mcr p15,0,r1,c7,c10,1
    mcr p15,0,r3,c7,c10,4
    mcr p15,0,r3,c8,c7,0
    /* ARM926EJ-S TRM 7.1: a taken branch refills the prefetch queue.
     * The later c7/c5/4 instruction traps on first-generation CX. */
    b 5f

5:  mov r1,#0xc0000000
    ldr r2,[r1,#16]
    ldr r3,=0x12810000
    cmp r2,r3
    bne 7f
    mov r3,r0
    mov r4,#4800
6:  ldmia r2!,{r5-r8}
    stmia r3!,{r5-r8}
    ldmia r2!,{r5-r8}
    stmia r3!,{r5-r8}
    sub r5,r3,#32
    mcr p15,0,r5,c7,c10,1
    subs r4,r4,#1
    bne 6b
    mcr p15,0,r4,c7,c10,4   /* r4 reached zero */
    str r0,[r1,#16]
    str r0,[r1,#20]
    mcr p15,0,r4,c7,c10,4
7:  msr cpsr_cxsf,r9
    pop {r0-r9,lr}
    /* Continue the pool initializer with LogPart's base in r10. */
    ldr r10,=pn_log_start
    ldr pc,=0x101b6fe8
.size pn_cx_surface,.-pn_cx_surface
