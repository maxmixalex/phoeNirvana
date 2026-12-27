/* SPDX-License-Identifier: MIT
 * Position-independent ARM926 loops shared by the two private services.
 * Never call out, change interrupt policy, or reorder device accesses.
 */
.syntax unified
.cpu arm926ej-s
.arm

/* The file and device libraries share this forward copy. Keep the original
 * frame, mismatched-alignment body and sub-word tail. The original aligned
 * path performs read-modify-write on the first partial word. Only disjoint
 * SDRAM ranges use wider load/store groups. Retain word order for overlaps. */
.section .pn_copy,"ax",%progbits
push {fp}
mov fp,sp
sub sp,sp,#84
str r0,[fp,#-72]
str r1,[fp,#-76]
str r2,[fp,#-80]
and r2,r0,#3
and r3,r1,#3
str r2,[fp,#-64]
str r3,[fp,#-60]
cmp r2,r3
bne .Ldifferent
bic r2,r0,#3
str r2,[fp,#-56]
bic r2,r1,#3
str r2,[fp,#-52]
cmp r3,#0
moveq r2,#0
beq .Lwords
/* Build the original 1..3 byte merge mask, including a zero length. */
rsb r2,r3,#4
ldr r0,[fp,#-80]
cmp r0,r2
movlo r2,r0
sub r0,r0,r2
str r0,[fp,#-80]
lsl r2,r2,#3
mvn r0,#0
mvn r0,r0,lsl r2
lsl r3,r3,#3
lsl r0,r0,r3
ldr r3,[fp,#-56]
ldr r2,[r3]
ldr r3,[fp,#-52]
ldr r1,[r3],#4
str r3,[fp,#-52]
ldr r3,[fp,#-56]
bic r2,r2,r0
and r0,r0,r1
orr r2,r2,r0
str r2,[r3],#4
str r3,[fp,#-56]
/* Preserve the ABI's last partial word for short copies. The comparison
 * against the bytes to alignment above still owns the condition flags. */
ldrhs r2,[fp,#-64]
.Lwords:
ldr r3,[fp,#-80]
cmp r3,#4
blo .Ltail
/* Nine saved registers lie in the original frame's dead temporaries. */
stmdb fp,{r1,r4-r10,ip}
ldr r0,[fp,#-56]
ldr r1,[fp,#-52]
cmp r3,#32
blo .Lsingle
sub r2,r0,#0x10000000
cmp r2,#0x04000000
bhs .Lsingle
rsb r2,r2,#0x04000000
cmp r2,r3
blo .Lsingle
sub r2,r1,#0x10000000
cmp r2,#0x04000000
bhs .Lsingle
rsb r2,r2,#0x04000000
cmp r2,r3
blo .Lsingle
subs r2,r0,r1
rsblo r2,r0,r1
cmp r2,r3
blo .Lsingle
sub r3,r3,#32
.Lbulk:
ldmia r1!,{r4-r10,ip}
subs r3,r3,#32
stmia r0!,{r4-r10,ip}
bhs .Lbulk
add r3,r3,#32
mov r2,ip
cmp r3,#4
blo .Ldone
.Lsingle:
sub r3,r3,#4
.Lone:
ldr r2,[r1],#4
subs r3,r3,#4
str r2,[r0],#4
bhs .Lone
add r3,r3,#4
.Ldone:
str r0,[fp,#-56]
str r1,[fp,#-52]
str r3,[fp,#-80]
ldmdb fp,{r1,r4-r10,ip}
b .Ltail
/* Branch targets in the untouched unaligned suffix. */
.org 0x1b4
.Ltail:
.org 0x220
.Ldifferent:

/* Identical PIO readers on both hosts. Fetch each FIFO word separately
 * and store it before fetching the next. Surrounding IRQ guards stay put. */
.section .pn_read_fifo,"ax",%progbits
lsrs r4,r6,#1
ldrcs r3,[r7]
strcs r3,[r5],#4
beq .Lread_done
.Lread_pair:
ldr r3,[r7]
str r3,[r5],#4
ldr r3,[r7]
str r3,[r5],#4
subs r4,r4,#1
bne .Lread_pair
.Lread_done:
ldr r0,[fp,#-24]

/* All three call layouts reserve their last word for the original
 * commit-register write. Keep each value and target address in order. */
.macro send_word src,port,scratch
ldr \scratch,[\src],#4
str \scratch,[\port]
.endm
.section .pn_write_fifo,"ax",%progbits
sub r4,r7,#1
mov r3,r6
cmp r4,#0
beq .Llast
.Lsend:
send_word r3,r5,r2
subs r4,r4,#1
bne .Lsend
sub r4,r7,#1
.Llast:
mov r3,r4
cmp r3,r4

.macro stacked_fifo port,index
ldr r1,[fp,#-36]
ldr r2,[fp,#4]
sub r2,r2,#1
str r2,[fp,#-\index]
ldr r3,[fp,#-\port]
lsrs r2,r2,#1
ldrcs ip,[r1],#4
strcs ip,[r3]
beq 2f
1:
send_word r1,r3,ip
send_word r1,r3,ip
subs r2,r2,#1
bne 1b
2:
ldr r2,[fp,#-\index]
mov r3,r2
cmp r2,r3
.endm
.section .pn_stack_8_12,"ax",%progbits
stacked_fifo 8,12
.section .pn_stack_12_8,"ax",%progbits
stacked_fifo 12,8
.section .pn_stack_16_12,"ax",%progbits
stacked_fifo 16,12

/* One flag byte describes four file-cache entries. Keep the original
 * dirty handlers and their error paths. Clean groups do not need a
 * redundant write of the same value. Never look beyond the last group. */
.section .pn_groups,"ax",%progbits
ldr ip,[fp,#-16]
mov r2,#0
ldr r3,[fp,#-44]
b .Lscan
.Ldirty:
str ip,[fp,#-16]
str r2,[fp,#-40]
mov r3,#0
str r3,[fp,#-36]
b .Lvisit
.Lvisit:
.org 204  /* original per-entry handler remains at offsets [36,204) */
ldr r3,[fp,#-36]
add r3,r3,#1
str r3,[fp,#-36]
cmp r3,#3
bls .Lvisit
ldr ip,[fp,#-16]
ldrb r3,[ip]
and r3,r3,#0xaa
strb r3,[ip]
ldr r2,[fp,#-40]
ldr r3,[fp,#-44]
.Ladvance:
add ip,ip,#1
add r2,r2,#4
.Lscan:
cmp r2,r3
bhs .Lfinish
ldrb r1,[ip]
tst r1,#0x55
beq .Ladvance
b .Ldirty
.Lfinish:
str ip,[fp,#-16]
str r2,[fp,#-40]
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

/* Spread two eight-bit parity values in parallel, then combine their
 * odd/even bits. Retain the two byte stores in order, even if aliased. */
.section .pn_interleave,"ax",%progbits
.arm
push {r2,ip}
and ip,r1,#255
and r2,r0,#255
orr r2,r2,ip,lsl #16
.macro spread mask,n
ldr ip,=\mask
orr r2,r2,r2,lsl #\n
and r2,r2,ip
.endm
spread 0x0f0f0f0f,4
spread 0x33333333,2
spread 0x55555555,1
orr r2,r2,r2,lsr #15
push {r3}
ldr r3,[sp,#4]
/* Leave NZCV as in the original fourth iteration. */
mov ip,#4
cmp ip,#3
mov ip,r2,lsr #8
strb ip,[r3]
pop {r3}
and r2,r2,#255
strb r2,[r3]
add sp,sp,#4
pop {ip}
bx lr
.ltorg
.section .note.GNU-stack,"",%progbits
