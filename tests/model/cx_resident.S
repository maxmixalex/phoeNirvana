/* Firebird-only startup. The stack below 0x13100000 is valid after M=1.
 * The private service runs from packed pages, never an identity-mapped OS. */
.syntax unified
.cpu arm926ej-s
.arm
.section .entry,"ax",%progbits
.global start
.type start,%function
start:
#ifdef PNR_SELECT_DISK
    push {r4,lr}
    bl bind_before_mapping
    pop {r4,lr}
    cmp r0,#0
    bxne lr
#endif
    ldr r0,=0x13400000
    mcr p15,0,r0,c2,c0,0
    mov r0,#1
    mcr p15,0,r0,c3,c0,0
    mov r0,#0
    mcr p15,0,r0,c8,c7,0
    mrc p15,0,r0,c1,c0,0
    bic r0,r0,#0x300
    orr r0,r0,#0x100
    orr r0,r0,#1
    mcr p15,0,r0,c1,c0,0
    nop
    nop
    b run_test
.section .note.GNU-stack,"",%progbits
