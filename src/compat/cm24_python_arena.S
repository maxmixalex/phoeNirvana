/* CM24 Python allocation: bounded native tiers and a PSMEM reserve.
 * r7 is the initializer's local selected-size carrier; its caller saves r7.
 * All other callee-saved registers and the original fallback/free ABI remain.
 */
#include "python-arena-config.h"
.syntax unified
.cpu arm926ej-s
.arm
.section .text,"ax",%progbits
.global pnpy_arena_alloc
.type pnpy_arena_alloc,%function
pnpy_arena_alloc:
    push {r4,r5,r6,r8,r9,r10,r11,lr}
    sub sp,sp,#8
    mov r4,r0
    mov r7,r0
    ldr r5,=pnpy_stats
    ldr r1,[r5]
    add r1,r1,#1
    str r1,[r5]
    cmp r4,#0x40000
    bne nondefault
    ldr r0,=0x11330390
    ldr r6,[r0]
    ldr r1,=0x11482568
    cmp r6,r1
    bne wrong_pool
    ldr r1,[r6,#20]
    ldr r2,=0x44594e41
    cmp r1,r2
    bne wrong_pool
    ldr r8,=pnpy_tiers
    mov r9,#0
next_tier:
    cmp r9,#PNPY_TIER_COUNT
    bhs fallback
    ldr r10,[r8,r9,lsl #2]
    add r11,r5,#44
    add r11,r11,r9,lsl #3
    add r9,r9,#1
    /* Counter is native total free payload, not a contiguous-space promise.
     * Include a split-header allowance before any preferred allocation.
     * The real allocator decides whether a contiguous extent is available. */
    ldr r1,[r6,#44]
    cmp r1,r10
    blo reserve_skip
    sub r1,r1,r10
    ldr r2,=PNPY_RESERVE_BYTES+64
    cmp r1,r2
    blo reserve_skip
    mov r0,r6
    mov r1,sp
    mov r2,r10
    mov r3,#0
    str r3,[sp]
    ldr r12,[r5,#4]
    add r12,r12,#1
    str r12,[r5,#4]
    ldr r12,[r11]
    add r12,r12,#1
    str r12,[r11]
#if PNPY_BEST_FIT_HINT
    bl pnpy_place_allocate
#else
    bl 0x103a9404
#endif
    str r0,[r5,#24]
    cmp r0,#0
    beq preferred_ok
    /* Only native NU_NO_MEMORY permits a smaller preferred retry. Other
     * statuses retain the original wrapper's error/recovery semantics. */
    cmn r0,#32
    beq next_tier
    b fallback
preferred_ok:
    ldr r0,[sp]
    mov r7,r10
    ldr r1,[r5,#8]
    add r1,r1,#1
    str r1,[r5,#8]
    ldr r1,[r11,#4]
    add r1,r1,#1
    str r1,[r11,#4]
    b done
reserve_skip:
    ldr r1,[r5,#68]
    add r1,r1,#1
    str r1,[r5,#68]
    b next_tier
nondefault:
    ldr r1,[r5,#36]
    add r1,r1,#1
    str r1,[r5,#36]
    b fallback
wrong_pool:
    ldr r1,[r5,#40]
    add r1,r1,#1
    str r1,[r5,#40]
fallback:
    ldr r1,[r5,#12]
    add r1,r1,#1
    str r1,[r5,#12]
    mov r0,r4
    bl 0x103292e0
    cmp r0,#0
    ldreq r1,[r5,#20]
    ldrne r1,[r5,#16]
    add r1,r1,#1
    streq r1,[r5,#20]
    strne r1,[r5,#16]
done:
    str r0,[r5,#28]
    str r7,[r5,#32]
    add sp,sp,#8
    pop {r4,r5,r6,r8,r9,r10,r11,pc}
.size pnpy_arena_alloc,.-pnpy_arena_alloc
.ltorg
.balign 4
pnpy_tiers:
    .word PNPY_TIER_0,PNPY_TIER_1,PNPY_TIER_2
.section .data,"aw",%progbits
.balign 4
.global pnpy_stats
.type pnpy_stats,%object
pnpy_stats:
    .space 72,0
.size pnpy_stats,.-pnpy_stats
