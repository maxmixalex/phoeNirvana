/* Model-only direct payload entry. No Boot2 or physical handoff claim. */
.syntax unified
.arm
.global _start
_start:
    mov r0, #0
    mov r1, #0
    ldr r2, =0x11000000
    ldr r3, =0x10010000
    bx r3
