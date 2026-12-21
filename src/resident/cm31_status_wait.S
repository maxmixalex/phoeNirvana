/* Private CM31 status completion. The builder imports only the six
 * indicated slices, never the zero padding between them. Commands,
 * status byte sampling and the original callers remain stock. */
.syntax unified
.cpu arm926ej-s
.arm
.text
.balign 4
.equ START,0x103876e8

/* Signature result. A completed non-ONFI probe still selects the stock
 * device table. Preserve the separate negative probe-error branch. */
.global pn_cm31_signature_result
.type pn_cm31_signature_result,%function
pn_cm31_signature_result:
    cmp r0,#0
    blt 0x103876b4
    beq 0x10387744
.size pn_cm31_signature_result, .-pn_cm31_signature_result

/* The only zero result of the parameter-page function is !ready. */
.org 0x1038771c - START
    beq 0x103876b4

/* Retain stock timeout, status sample and error convention. A stopped
 * scheduler cannot turn polling into an unlimited wait. A deadline
 * before the first sample returns busy, never stale stack contents.
 * Stock used 40 bytes including the saved registers. */
.org 0x10388a88 - START
.global pn_cm31_status_wait
.type pn_cm31_status_wait,%function
pn_cm31_status_wait:
    push {r4,r5,fp,lr}
    add fp,sp,#12
    sub sp,sp,#24
    mov r4,r0
    mov r5,#65536
    mov r0,#0
    str r0,[sp,#16]
    mov r0,sp
    mov r1,#5
    bl 0x10381688
.Lnext:
    mov r0,sp
    bl 0x10381724
    cmp r0,#0
    bne .Ldone
    mov r0,r4
    add r1,sp,#16
    bl 0x10388ec4
    ldr r0,[sp,#16]
    tst r0,#0x40
    bne .Ldone
    subs r5,r5,#1
    bne .Lnext
.Ldone:
    ldr r0,[sp,#16]
    and r0,r0,#0xc1
    eor r0,r0,#0x40
    add sp,sp,#24
    pop {r4,r5,fp,pc}
.size pn_cm31_status_wait, .-pn_cm31_status_wait

/* READID 90h, unlike RESET or PARAMETER PAGE, need not raise a
 * controller completion event. After the 00h address read, the PL350
 * event can be clear for the entire 20h signature transaction. Neither
 * READID command needs a scheduler timeout or a separate STATUS command.
 * Give both unbuffered accesses a finite setup interval. 2^17 iterations
 * take at least 2^18 instruction cycles (~2 ms at 132 MHz), matching the
 * intent of the CM31 launcher delay, with no new timer mapping. */
.macro readid_setup
    mov r3,#131072
1:  subs r3,r3,#1
    bne 1b
.endm
.Lsignature:
    readid_setup
    b 0x10388d64
    nop
.if (. - pn_cm31_status_wait) != 128
.error "status wait footprint"
.endif
/* Native 00h command at 10388cc0 has r0=interface and r2=0.
 * Reuse these live values for the same stack-local data pointer and
 * zero index. Leave the native byte loop and its return unchanged. */
.org 0x10388cc4 - START
    readid_setup
    ldr r3,[r0,#4]
    orr r3,r3,#0x280000
    str r3,[fp,#-12]
    str r2,[fp,#-8]
.org 0x10388d60 - START
    b .Lsignature

/* The read path needs READY only. Error and write-protect describe
 * previous operations. Never issue READ0 or start data transfer while
 * busy. The caller already returns failure when this helper returns 0. */
.org 0x103898a8 - START
.global pn_cm31_read_resume
.type pn_cm31_read_resume,%function
pn_cm31_read_resume:
    push {r4,r5,fp,lr}
    add fp,sp,#12
    sub sp,sp,#8
    mov r4,r0
    bl pn_cm31_status_wait
    tst r0,#0x40
    movne r0,#0
    bne .Lend
    ldr r1,[r4,#4]
    mov r0,#0
    str r0,[r1]
    mov r0,#1
.Lend:
    add sp,sp,#8
    pop {r4,r5,fp,pc}
.size pn_cm31_read_resume, .-pn_cm31_read_resume
.org 0x103898e8 - START
