/* SPDX-License-Identifier: MIT
 * Position-independent ARM926 loops shared by the two private services.
 * Never call out, change interrupt policy, or reorder device accesses.
 */
.syntax unified
.cpu arm926ej-s
.arm

/* The two REL copy routines each enter this body with r3 >= 4 and
 * both pointers word aligned. Their original code still handles the
 * prefix, tail, different alignments and zero-length copies. Keep the
 * same sequence even for overlapping copies. The top eight bytes of
 * the existing 84-byte frame are unused on this branch. */
.section .pn_copy,"ax",%progbits
stmdb fp,{r0,r1}
ldr r0,[fp,#-56]
ldr r1,[fp,#-52]
sub r3,r3,#4
1:
ldr r2,[r1],#4
subs r3,r3,#4
str r2,[r0],#4
bhs 1b
add r3,r3,#4
str r0,[fp,#-56]
str r1,[fp,#-52]
str r3,[fp,#-80]
ldmdb fp,{r0,r1}

/* Hamming position accumulator for the original spare-area code.
 * Number bits low to high from 3, reserving powers of two for parity.
 * Do not assume a fixed spare size, address alignment or initial seed. */
.section .pn_hamming,"ax",%progbits
push {r1,r4,r5}
mov r4,#3
cmp r1,#0
beq 2f
1:
ldrb r3,[r0],#1
.rept 8
sub r5,r4,#1
tst r5,r4
addeq r4,r4,#1
movs r3,r3,lsr #1
eorcs r2,r2,r4
add r4,r4,#1
.endr
subs r1,r1,#1
bne 1b
2:
mov r3,r2
mov r0,r2
cmp r1,#0
mvn r2,#0
pop {r1,r4,r5}
bx lr

/* The 128-entry lock table uses 12-byte entries. Keep first-match
 * order, including key zero, and reuse the existing address literal. */
.section .pn_lock,"ax",%progbits
.thumb
.balign 4
movs r1,r0
ldr r0,[pc,#28]
movs r2,#0
1:
ldr r3,[r0]
cmp r1,r3
beq 2f
adds r0,#12
adds r2,#1
cmp r2,#128
bne 1b
movs r0,#0
2:
bx lr
.section .note.GNU-stack,"",%progbits
