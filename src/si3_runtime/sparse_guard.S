/* SPDX-License-Identifier: MIT
 * Check the WHOLE registered FX write before entering the transaction
 * gateway. Refusing an unbacked range here leaves reads and close alive.
 * The ordinary entry still owns handle, bounds and buffer validation.
 */
.syntax unified
.arm
.text
.global pn_disk_admit
.type pn_disk_admit,%function
pn_disk_admit:
    push {r4,r5,r6,lr}       /* displaced disk_io prologue */
    ldr ip,[sp,#16]
    cmp ip,#0                /* read flag */
    bne .Lnormal
    ldr ip,=0x1153bf80
    ldr r4,[ip]
    cmp r4,#1
    bne .Lnormal
    cmp r3,#0
    beq .Lnormal
    adds r4,r1,r3
    bcs .Lnormal
    cmp r4,#40960
    bhi .Lnormal
    cmp r4,#1
    bls .Lnormal            /* REL master is always backed */
    sub r4,r4,#2
    mov r4,r4,lsr #5        /* last block */
    subs r5,r1,#1
    movcc r5,#0
    mov r5,r5,lsr #5        /* first block */
    ldr r6,[ip,#24]         /* remaining allocations after the last sync */
    sub ip,ip,#192          /* 1280-bit presence map */
.Lcheck:
    mov lr,r5,lsr #5
    ldr lr,[ip,lr,lsl #2]
    and r12,r5,#31
    movs lr,lr,lsr r12
    tst lr,#1
    bne .Lnext
    subs r6,r6,#1
    bcc .Lrefuse
.Lnext:
    ldr ip,=0x1153bec0
    add r5,r5,#1
    cmp r5,r4
    bls .Lcheck
.Lnormal:
    b pn_disk_io_continue
.Lrefuse:
    ldr r5,=0x1153bf80
    mov r4,#1
    str r4,[r5,#20]
    ldr r0,=-3035            /* PNVB_IO_ERROR, no dispatcher state change */
    pop {r4,r5,r6,pc}
.size pn_disk_admit,.-pn_disk_admit
