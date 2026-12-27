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
.ltorg
/* The non-CAS 6.4 pool initializer gives us the actual dynamic-pool
 * low/high bounds in r7/r6. The tail sits under a coarse table with
 * 64 KiB mappings and a separate unmapped OS guard. Only reserve a
 * second surface if this layout is available. Preserve the original
 * size and the first W51 scanout on any other layout. */
.org 0x400
.global pn_cx_reserve
.type pn_cx_reserve,%function
pn_cx_reserve:
    push {r0-r5,r8-r10,lr}
    mrs r8,cpsr
    orr r0,r8,#0xc0
    msr cpsr_c,r0
    rsb ip,r7,r6
    ldr r9,=PN_CX_FLIP
    mov r0,#0
    str r0,[r9]
    str r0,[r9,#4]
    ldr r1,=PN_CX_FRONT_TABLE
    ldr r2,[r1,#0x330]
    ldr r3,=(PN_CX_FRONT_BASE | 0xffa)
    cmp r2,r3
    bne .Ldone
    /* No placement in the small memory profile. Require a complete
     * aligned tail within one coarse table, outside all other pools. */
    cmp ip,#0x1000000
    blo .Ldone
    ldr r1,=0x14000000
    cmp r6,r1
    bhi .Ldone
    movs r0,r6,lsl #16
    bne .Ldone
    sub r4,r6,#0x40000
    sub r1,r6,#1
    eor r0,r4,r1
    movs r0,r0,lsr #20
    bne .Ldone
    mrc p15,0,r0,c2,c0,0
    lsr r0,r0,#14
    lsl r0,r0,#14
    mov r1,r4,lsr #20
    ldr r0,[r0,r1,lsl #2]
    mov r1,r0,lsl #22
    cmp r1,#0x04400000
    bne .Ldone
    mov r0,r0,lsr #10
    mov r0,r0,lsl #10
    cmp r0,#0x10000000
    blo .Ldone
    cmp r0,#0x11400000
    bhs .Ldone
    mov r1,r4,lsr #12
    and r1,r1,#255
    add r0,r0,r1,lsl #2
    mov r2,#0
    ldr r3,=0xffd
.Lcheck:
    add r1,r4,r2,lsl #12
    mov r1,r1,lsr #16
    orr r1,r3,r1,lsl #16
    ldr r5,[r0,r2,lsl #2]
    cmp r5,r1
    bne .Ldone
    add r2,r2,#1
    cmp r2,#64
    blo .Lcheck
    /* Keep 56 KiB of the first page WB for PSMEM. The last two
     * 4 KiB subpages and all three remaining 64 KiB pages are WT. */
    sub r10,r6,#PN_CX_FRONT_BYTES
    mov r3,r10
.Linvalidate:
    mcr p15,0,r3,c7,c14,1
    add r3,r3,#32
    cmp r3,r6
    blo .Linvalidate
    mov r2,#0
    ldr r3,=0xffe
.Lpages:
    cmp r2,#14
    biceq r3,r3,#4
    cmp r2,#16
    ldrhs r3,=0xff9
    add r1,r4,r2,lsl #12
    movhs r1,r1,lsr #16
    movhs r1,r1,lsl #16
    orr r1,r1,r3
    str r1,[r0,r2,lsl #2]
    add r2,r2,#1
    cmp r2,#64
    blo .Lpages
    add r2,r0,#256
.Lclean:
    mcr p15,0,r0,c7,c10,1
    add r0,r0,#32
    cmp r0,r2
    blo .Lclean
    mov r2,#0
    mcr p15,0,r2,c7,c10,4
    mcr p15,0,r2,c8,c7,0
    b .Lready
.Lready:
    sub ip,r10,r7
    str r10,[r9]
.Ldone:
    msr cpsr_cxsf,r8
    pop {r0-r5,r8-r10,lr}
    ldr pc,=0x101b7044
.size pn_cx_reserve,.-pn_cx_reserve
.ltorg
