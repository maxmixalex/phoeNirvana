.syntax unified
.arm
.text
.global _start
_start:
    mov r0, #0
    cmp r0, #1
    mrsne r1, cpsr       /* Only this site is rewritten: virtual status. */
    mrs r2, cpsr         /* Deliberately raw for measuring actual User mode. */
    mrc p15, 0, r3, c0, c0, 0
    ldr r4, =0x01000100
    str r1, [r4]
    str r2, [r4, #4]
    str r3, [r4, #8]
    mov r5, #42
    str r5, [r4, #12]
1:  b 1b
