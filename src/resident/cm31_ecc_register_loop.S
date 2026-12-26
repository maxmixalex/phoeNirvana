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
    /* Pair i and i+1 with even i. Their high seven row bits match,
     * so only unequal parity contributes i. The low bit is the XOR
     * of all odd-position parities, accumulated separately in r6.
     * Keep byte reads in the same order, including unaligned buffers. */
.Lpair:
    ldrb r7,[r0],#1
    ldrb r7,[r1,r7]
    ldrb r3,[r0],#1
    ldrb r3,[r1,r3]
    eor r6,r6,r3
    eor r7,r7,r3
    tst r7,#0x40
    eorne r5,r5,r2
    eor r4,r4,r7
    add r2,r2,#2
    cmp r2,#256
    bne .Lpair
    tst r6,#0x40
    eorne r5,r5,#1
    /* XOR of complemented row numbers is the same XOR with
     * 0xff toggled once per selected byte. */
    tst r4,#0x40
    moveq r6,r5
    mvnne r6,r5
    and r4,r4,#0x3f
    strb r4,[fp,#-17]
    strb r5,[fp,#-15]
    strb r6,[fp,#-16]
    strh r2,[fp,#-14]
    strb r3,[fp,#-18]
    pop {r4,r5,r6,r7}
    b .Loriginal_tail
.Ltable_pointer:
    .ifndef PNR_ECC_PARITY
    .set PNR_ECC_PARITY, 0x108aacc0
    .endif
    .word PNR_ECC_PARITY
.size pn_ecc_register_loop,.-pn_ecc_register_loop
/* Exact160-byte original loop extent; the original tail starts here. */
.org 160
.Loriginal_tail:
