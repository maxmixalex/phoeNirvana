/* Project-owned register loop for the reviewed CM-C CAS OS 3.1 ECC leaf.
 * This is an offline private-capsule transform, not a physical firmware patch.
 * Keep the original parity table, interleave helper, output stores and ABI.
 * The builder permits only this 160-byte extent after verifying all source
 * capsule pages. The extra four saved registers stay inside the original
 * leaf's maximum 64-byte private stack frame.
 */
.syntax unified
.cpu arm926ej-s
.arm
.section .text.pn_ecc_register_loop,"ax",%progbits
.global pn_ecc_register_loop
.type pn_ecc_register_loop,%function
pn_ecc_register_loop:
    push {r4,r5,r6,r7}
    ldr r0,[fp,#-12]
    ldr r1,.Ltable_pointer
    mov r2,#0
    mov r4,#0
    mov r5,#0
    mov r6,#0
.Lbyte:
    ldrb r3,[r0,r2]
    ldrb r3,[r1,r3]
    eor r4,r4,r3
    tst r3,#0x40
    eorne r5,r5,r2
    mvnne r7,r2
    eorne r6,r6,r7
    add r2,r2,#1
    cmp r2,#256
    bne .Lbyte
    and r4,r4,#0x3f
    strb r4,[fp,#-17]
    strb r5,[fp,#-15]
    strb r6,[fp,#-16]
    strh r2,[fp,#-14]
    strb r3,[fp,#-18]
    pop {r4,r5,r6,r7}
    b .Loriginal_tail
.Ltable_pointer:
    .word 0x108aacc0
.size pn_ecc_register_loop,.-pn_ecc_register_loop
/* Exact160-byte original loop extent; the original tail starts here. */
.org 160
.Loriginal_tail:
