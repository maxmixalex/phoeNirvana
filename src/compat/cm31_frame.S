/* SPDX-License-Identifier: MIT
 * 320x240 CM colour LCD, 6.4. Assemble with arm-none-eabi-as, extract
 * .text with objcopy -O binary. Entry replaces the now-unused GPIO23
 * save/drive routine only in the paired colour module that removes its
 * caller. Original generic copy, overlap and whole-span clean are retained.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
start:                        /* 0x11534d3c, from 11534b84 */
    bne start-0x198           /* unaligned -> 11534ba4 */
    cmp r1,#0x25800
    bne start-0x1b4           /* generic aligned -> 11534b88 */
    /* Restrict the extra reads to disjoint complete frames in CM RAM.
     * Last possible base here 11fbfffc, last byte 11fe57fb. */
    eor ip,r0,#0x10000000
    eor r5,r3,#0x10000000
    cmp ip,#0x1fc0000
    cmplo r5,#0x1fc0000
    bhs start-0x1b4
    cmp r3,r0
    subhs ip,r3,r0
    sublo ip,r0,r3
    cmp ip,r1
    blo start-0x1b4
    push {r4-r11}
    mov r2,r0
    add lr,r0,r1
block:
    ldmia r3!,{r4-r7}
    ldmia r2,{r8-r11}
    cmp r4,r8
    cmpeq r5,r9
    cmpeq r6,r10
    cmpeq r7,r11
    stmiane r2,{r4-r7}
    add r2,r2,#16
    cmp r2,lr
    blo block
    pop {r4-r11}
    b start-0x124             /* 11534c18: clean all, drain, restore CPSR */
