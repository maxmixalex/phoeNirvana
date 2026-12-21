/* SPDX-License-Identifier: MIT
 * In-place ARM926 replacements for 6.4.0.74 opaque RGB565 row loops.
 * Keep clipping, stride, alpha operations and synchronization in native code.
 * No stack, calls or additional storage. Branches are section-relative.
 */
.syntax unified
.arm
.cpu arm926ej-s
.section .fill,"ax",%progbits
/* 10034440..100344af. r0 pixels, r2 destination, r4 drawing context.
 * r1,r3,r7,ip,lr are scratch in this loop. The row advance uses r2, not
 * r3, after the original loop. r5/r6/r8 are row counter, gap and height. */
    cmp r0,#0
    beq fill_end
    mov lr,r0
    ldrh r1,[r4,#0x38]
    tst r2,#1
    bne fill_tail
    tst r2,#2
    strhne r1,[r2],#2
    subne lr,lr,#1
    cmp lr,#8
    blo fill_remainder
    orr r1,r1,r1,lsl #16
    mov r3,r1
    mov r7,r1
    mov ip,r1
1:  stmia r2!,{r1,r3,r7,ip}
    sub lr,lr,#8
    cmp lr,#8
    bhs 1b
fill_remainder:
    cmp lr,#0
    beq fill_end
fill_tail:
    strh r1,[r2],#2
    subs lr,lr,#1
    bne fill_tail
    b fill_end
.org 0x70
fill_end:

.section .copy,"ax",%progbits
/* 1002c640..1002c6b7. r0 source, ip destination, r4 words. r6 is the
 * cursor restore flag and must survive. For overlapping or nonaligned spans keep the exact
 * forward single-word order. LDM/STM never access across a row edge. */
    cmp r4,#0
    beq copy_end
    mov lr,r4
    orr r1,r0,ip
    tst r1,#3
    bne copy_tail
    cmp r0,ip
    subhs r1,r0,ip
    sublo r1,ip,r0
    cmp r1,r4,lsl #2
    blo copy_tail
    cmp lr,#3
    blo copy_tail
2:  ldmia r0!,{r1,r2,r3}
    stmia ip!,{r1,r2,r3}
    sub lr,lr,#3
    cmp lr,#3
    bhs 2b
    cmp lr,#0
    beq copy_end
copy_tail:
    ldr r1,[r0],#4
    str r1,[ip],#4
    subs lr,lr,#1
    bne copy_tail
    b copy_end
.org 0x78
copy_end:

/* Restore a cached translucent window onto the active paint region.
 * Keep the caller's display-space clip (GC + 12). A full-screen restore
 * darkens pixels outside the freshly painted area on every scroll.
 * The dialog's own box is too small: the shade also covers its backdrop.
 * Preserve full canvas dimensions on the stack, zero origin and offsets. */
.section .damage,"ax",%progbits
    ldr r0, [r4,#12]
    add ip, r0, #12
    ldmia ip, {r1,r2,r3,r7}
    ldr ip, [sp,#0x50]
    str ip, [sp]
    add ip, sp, #4
    stmia ip, {r1,r2,r3,r7}
    mov r7, #0
    mov r1, r7
    mov r2, r7
    ldr r3, [sp,#0x54]
    nop
