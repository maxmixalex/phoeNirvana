/* SPDX-License-Identifier: MIT
 * Fold 16 bytes at a time for the resident's 256-byte NAND ECC.
 * Each output bit of the column table is a parity, so lookup(XOR)
 * equals XOR(lookup). The row code selects bytes by address bits.
 * Keep byte loads for unaligned buffers and non-private addresses.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_ecc_words
.type pn_ecc_words,%function
.macro fold reg
    eor \reg,\reg,\reg,lsr #16
    eor \reg,\reg,\reg,lsr #8
    and \reg,\reg,#255
    ldrb \reg,[r1,\reg]
.endm
pn_ecc_words:
    push {r4-r7}
    ldr r0,[fp,#-12]
    tst r0,#3
    bne .Lbytes
    sub r1,r0,#PN_ECC_RAM
    ldr r2,=0xfff00       /* last complete block, including page 255 */
    cmp r1,r2
    bhi .Lbytes
    push {r8,r9,ip,lr}
    ldr r1,=PN_ECC_TABLE
    mov r2,#0
    mov r5,#0
    mov r6,#0
    mov r7,#0
    mov r8,#0
    /* The smaller gateway places only this position-independent loop
     * in the old private RX extent. Keep it free of external literals. */
    .global pn_ecc_block
    .type pn_ecc_block,%function
pn_ecc_block:
.Lblock:
    ldmia r0!,{r3,r4,ip,lr}
    eor r9,r4,lr
    eor r6,r6,r9          /* bytes with address bit 2 */
    eor r7,r7,ip
    eor r7,r7,lr          /* bytes with address bit 3 */
    eor r9,r9,r3
    eor r9,r9,ip
    eor r8,r8,r9          /* four independent lane checksums */
    fold r9
    tst r9,#0x40
    eorne r5,r5,r2        /* bits 4..7 shared by this whole block */
    add r2,r2,#16
    cmp r2,#256
    bne .Lblock
    .size pn_ecc_block,.-pn_ecc_block
    fold r6
    tst r6,#0x40
    eorne r5,r5,#4
    fold r7
    tst r7,#0x40
    eorne r5,r5,#8
    mov r7,r8,lsr #16
    eor r7,r7,r7,lsr #8   /* lanes 2,3 */
    and r7,r7,#255
    ldrb r7,[r1,r7]
    tst r7,#0x40
    eorne r5,r5,#2
    eor r6,r8,r8,lsr #16
    mov r6,r6,lsr #8      /* lanes 1,3 for the common tail */
    and r6,r6,#255
    ldrb r6,[r1,r6]
    mov r4,r8
    fold r4
    ldrb r3,[r0,#-1]
    ldrb r3,[r1,r3]
    pop {r8,r9,ip,lr}
    ldr pc,=PN_ECC_FINISH
.Lbytes:
    ldr pc,=PN_ECC_BYTES
.ltorg
.size pn_ecc_words,.-pn_ecc_words
