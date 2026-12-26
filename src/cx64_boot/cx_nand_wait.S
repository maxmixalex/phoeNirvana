/* CX 4.5 PL350. Bound both scheduler-based waits as on CM31. The
 * original 30 ms timer, final STATUS sample, strict write checks and
 * all ready-path command sequences stay in the resident. */
.syntax unified
.cpu arm926ej-s
.arm
.text
.balign 4
.equ START,0x1045fddc
.global pn_cx_parameter_error
pn_cx_parameter_error:
    /* Parameter request returned !ready. Do not mistake that for a
     * completed non-ONFI signature probe (which still uses the ID table). */
    beq 0x1045fd74

/* Both callers have the same 40-byte frame. fp-28 is unused between
 * the interface pointer (fp-32) and timer (fp-24). STATUS unconditionally
 * writes the whole result at fp-8 before it is ever used. */
.macro budget
    mov r3,#65536
    str r3,[fp,#-28]
.endm

/* r0 is the stock timer expiration result. When the counter reaches
 * zero, SUBS 1-1 leaves carry set, so BLO cannot repeat. Otherwise CMP
 * clears carry only if the timer has not expired. On either limit fall
 * through to the native final STATUS and its original error convention. */
.macro retry sample
    ldr r3,[fp,#-28]
    subs r3,r3,#1
    str r3,[fp,#-28]
    cmpne r0,#1
    blo \sample
.endm

.org 0x104611f8 - START
    budget
.org 0x1046122c - START
    bne 0x10461250
.org 0x1046123c - START
    retry 0x10461210

/* Full-page and spare-only readers used to ignore !ready. Their saved
 * registers and IRQ frame match. Do not touch FIFO or outputs on error. */
.macro guarded_copy
    cmp r0,#0
    beq .Lread_failure
    mov r1,r4
    bl .Lcopy
.endm
.org 0x104618d4 - START
    guarded_copy
.org 0x10461b58 - START
    guarded_copy

.org 0x10462110 - START
.global pn_cx_read_resume
pn_cx_read_resume:
    push {r4,lr}
    mov r4,r0
    bl 0x104611e8
    /* Like CM31, require READY for READ0. WP and FAIL refer to writes. */
    tst r0,#0x40
    ldr r1,[r4,#4]
    mov r0,#0
    streq r0,[r1]
    moveq r0,#1
    pop {r4,pc}
.Lcopy:
    mov r0,r7
    mov r2,r6
    bx r5
.Lread_failure:
    ldr r0,[fp,#-24]
    bl 0x103b2788
    mov r3,#0
    b 0x1046192c

.org 0x10462160 - START
    budget
.org 0x10462194 - START
    bne 0x104621b8
.org 0x104621a4 - START
    retry 0x10462178
