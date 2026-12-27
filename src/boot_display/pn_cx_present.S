/* SPDX-License-Identifier: MIT
 * Exact RGB565 changes at the 6.4 display boundary. Like cm31_frame.S,
 * compare the already rendered pixels and publish a changed 16-byte
 * run with one STM. The source is always row-major. For the W panel
 * only the register layout changes, no auxiliary framebuffer is needed.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.type pn_cx_present_rgb,%function
.global pn_cx_present_rgb

/* Compare one 8-pixel vertical or horizontal run. r0 never advances
 * conditionally. No hash or dirty bit can conceal an app's direct write. */
.macro publish a,b,c,d
    ldmia r0,{r2,r3,ip,lr}
    cmp \a,r2
    cmpeq \b,r3
    cmpeq \c,ip
    cmpeq \d,lr
    stmiane r0,{\a,\b,\c,\d}
.endm

/* Swap the inner two halfwords of a 2x2 tile. */
.macro pair left,right
    eor r3,\right,\left,lsr #16
    and r3,r3,r2
    eor \left,\left,r3,lsl #16
    eor \right,\right,r3
.endm

pn_cx_present_rgb:
    push {r4-r11,lr}
    cmp r2,#240
    beq .Lcolumns
    add r8,r0,#153600
.Lrows:
    ldmia r1!,{r4-r7}
    publish r4,r5,r6,r7
    add r0,r0,#16
    cmp r0,r8
    blo .Lrows
    pop {r4-r11,pc}

.Lcolumns:
    /* Process up to 16 columns at a time, 8 rows per tile. Make the
     * first and last stripes shorter when the source starts partway
     * through a 32-byte cache line. Each row has a 640-byte pitch, so
     * the same alignment applies all the way down. Centre r1 so +/-
     * four row strides fit one LDR. */
    sub sp,sp,#20
    add r1,r1,#1920
    mov r2,#640
.Lstripe:
    and r3,r1,#31
    rsb r3,r3,#32
    cmp r2,r3
    movlo r3,r2
    sub r2,r2,r3
    str r2,[sp]
    str r3,[sp,#12]          /* source bytes in this stripe */
    rsb r2,r3,r3,lsl #4
    lsl r2,r2,#4
    str r2,[sp,#16]          /* corresponding bytes of scanout */
    mov r2,#30
    str r2,[sp,#4]
.Ltile:
    ldr r2,[sp,#12]
    add r2,r1,r2
    str r2,[sp,#8]
.Lpair:
    ldr r4,[r1,#-1920]
    ldr r8,[r1,#-1280]
    ldr r5,[r1,#-640]
    ldr r9,[r1]
    ldr r6,[r1,#640]
    ldr r10,[r1,#1280]
    ldr r7,[r1,#1920]
    ldr r11,[r1,#2560]
    ldr r2,=0xffff
    pair r4,r8
    pair r5,r9
    pair r6,r10
    pair r7,r11
    publish r4,r5,r6,r7
    add r0,r0,#480
    publish r8,r9,r10,r11
    add r0,r0,#480
    ldr r2,[sp,#8]
    add r1,r1,#4
    cmp r1,r2
    blo .Lpair
    ldr r3,[sp,#16]
    sub r0,r0,r3
    add r0,r0,#16
    ldr ip,[sp,#12]
    add r1,r1,#5120
    sub r1,r1,ip
    ldr r2,[sp,#4]
    subs r2,r2,#1
    str r2,[sp,#4]
    bne .Ltile
    sub r0,r0,#480
    add r0,r0,r3
    sub r1,r1,#153600
    add r1,r1,ip
    ldr r2,[sp]
    cmp r2,#0
    bne .Lstripe
    add sp,sp,#20
    pop {r4-r11,pc}
.size pn_cx_present_rgb,.-pn_cx_present_rgb

/* W compatibility handoff only. r1 is a whole number of 32-byte runs. */
.type pn_cx_blank_rgb,%function
.global pn_cx_blank_rgb
pn_cx_blank_rgb:
    push {r4-r9}
    mov r2,#0
    mov r3,#0
    mov r4,#0
    mov r5,#0
    mov r6,#0
    mov r7,#0
    mov r8,#0
    mov r9,#0
1:  stmia r0!,{r2-r9}
    subs r1,r1,#32
    bne 1b
    mcr p15,0,r2,c7,c10,4
    pop {r4-r9}
    bx lr
.size pn_cx_blank_rgb,.-pn_cx_blank_rgb
.section .note.GNU-stack,"",%progbits
