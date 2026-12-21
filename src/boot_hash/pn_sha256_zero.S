/* SPDX-License-Identifier: MIT
 * SHA-256 compression for exactly one verified all-zero message block.
 * FIPS 180-4 sections 4.2.2 and 6.2.2. W[0..15] = 0 implies W[16..63]
 * = 0 by induction. The state still goes through every round and addition.
 * r0 = state, r1 walks the 64 constants. No unaligned loads. */
.syntax unified
.arm
.section .text.pn_sha256_zero_block,"ax",%progbits
.balign 4
.Lk:
.word 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5
.word 0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
.word 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3
.word 0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
.word 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc
.word 0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
.word 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7
.word 0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
.word 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13
.word 0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
.word 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3
.word 0xd192e819,0xd6990624,0xf40e3585,0x106aa070
.word 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5
.word 0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
.word 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208
.word 0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
.Lend:
.macro round a,b,c,d,e,f,g,h
    ldr r2,[r1],#4
    eor r3,\e,\e,ror #5
    eor lr,\f,\g
    add \h,\h,r2
    eor r3,r3,\e,ror #19
    and lr,lr,\e
    eor lr,lr,\g
    add \h,\h,r3,ror #6
    eor r3,\a,\a,ror #11
    add \h,\h,lr
    eor r2,\a,\b
    and ip,ip,r2
    eor r3,r3,\a,ror #20
    eor ip,ip,\b
    add \d,\d,\h
    add \h,\h,r3,ror #2
    add \h,\h,ip
    mov ip,r2
.endm
.global pn_sha256_zero_block
.hidden pn_sha256_zero_block
.type pn_sha256_zero_block,%function
pn_sha256_zero_block:
    push {r4-r11,lr}
    adr r1,.Lk
    ldmia r0,{r4-r11}
    eor ip,r5,r6
.Lrounds:
    round r4,r5,r6,r7,r8,r9,r10,r11
    round r11,r4,r5,r6,r7,r8,r9,r10
    round r10,r11,r4,r5,r6,r7,r8,r9
    round r9,r10,r11,r4,r5,r6,r7,r8
    round r8,r9,r10,r11,r4,r5,r6,r7
    round r7,r8,r9,r10,r11,r4,r5,r6
    round r6,r7,r8,r9,r10,r11,r4,r5
    round r5,r6,r7,r8,r9,r10,r11,r4
    adr r2,.Lend
    cmp r1,r2
    bne .Lrounds
    ldmia r0,{r1-r3,ip}
    add r4,r4,r1
    add r5,r5,r2
    add r6,r6,r3
    add r7,r7,ip
    add lr,r0,#16
    ldmia lr,{r1-r3,ip}
    add r8,r8,r1
    add r9,r9,r2
    add r10,r10,r3
    add r11,r11,ip
    stmia r0,{r4-r11}
    pop {r4-r11,pc}
.size pn_sha256_zero_block,.-pn_sha256_zero_block
.section .note.GNU-stack,"",%progbits
