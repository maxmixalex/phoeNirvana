/* SPDX-License-Identifier: MIT
 * ARM926 guest fixed-block lookup. The table is populated at boot. Keep
 * the live entry count and per-slot threshold, including fallback after
 * a full pool. r4 starts before the first threshold, then advances by one
 * five-word slot in the load itself. r5 counts attempted slots.
 * No allocator metadata, memory barrier or free path changes.
 */
.syntax unified
.arm
.cpu arm926ej-s
.text
entry:
    push {r4-r8, lr}
    ldr r6, [pc, #0x70]     /* original table pointer at entry + 0x7c */
    sub sp, sp, #8
    mov r7, r0
    mov r4, r6
    mov r5, #0
check:
    ldr r3, [r6]
    cmp r3, r5
    add r5, r5, #1
    ble none
    ldr r0, [r4,#20]!
    cmp r0, r7
    blo check
    ldr r0, [r4,#-16]
    add r1, sp, #4
    mov r2, #0
    bl entry - (0x10421458 - 0x103a5cb0)
    cmp r0, #0
    bne check
    ldr r0, [sp,#4]
    add sp, sp, #8
    pop {r4-r8,pc}
none:
    mov r0, #0
    add sp, sp, #8
    pop {r4-r8,pc}
