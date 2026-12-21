/* SPDX-License-Identifier: MIT
 * CM native landscape cursor. Assemble with arm-none-eabi-as and extract
 * .text with objcopy -O binary. Loaded at 0x1000983c in the 6.4 RAM image.
 * r0 = driver state, r1 = x, r2 = y, after the native range check.
 * No top/left clipping needed for an unsigned landscape origin.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
orr r1,r1,r2,lsl #16
str r1,[r0],#4
mov r2,#0
stm r0,{r1,r2}
mov r3,#0xc0000000
str r2,[r3,#0xc14]
str r1,[r3,#0xc10]
bx lr
/* Upload a 32x32 LBBP tile to PL111 cursor slot 0, destination c0000800.
 * Both native call sites ignore the return value. For each (x,y) output
 * the original tile's (31-y,x) pixel. Form a complete little-endian
 * word before each device store. The input image remains read only.
 * The 256-byte aligned destination wraps its low byte after 64 stores.
 */
copy:
push {r4-r7,lr}
mov r3,#0
add r1,r1,#7
row:
mov r2,#8
byte:
mov r4,#4
pixel:
ldrb r5,[r1],#8
mov r5,r5,lsr r3
and r5,r5,#3
orr r6,r5,r6,lsl #2
subs r4,r4,#1
bne pixel
mov r7,r7,lsr #8
orr r7,r7,r6,lsl #24
subs r2,r2,#1
tst r2,#3
streq r7,[r0],#4
cmp r2,#0
bne byte
add r3,r3,#2
ands r3,r3,#7
subeq r1,r1,#1
sub r1,r1,#256
tst r0,#255
bne row
pop {r4-r7,pc}

.if (. - copy) != 100
.error "CM landscape upload size changed"
.endif
