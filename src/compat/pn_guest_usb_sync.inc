/* SPDX-License-Identifier: MIT */
/* Called by a non-linking branch replacing just MOV r0,#1 on the
 * NU_TIMEOUT arm of the native event wait. Re-enter at the original
 * LDR r2; the next instruction loads r3 too. No call, writes, lock
 * changes, interrupt changes, or MMIO. Only look further up the stack
 * after proving each containing frame. A different caller keeps ERROR.
 *
 * The wait has reacquired the channel mutex. In the matching buffer
 * reader the saved r4 is precisely the queue the original caller is
 * about to recheck. A changed/nonempty queue keeps ERROR too. */
.section .text.pncm_usb_sync_log_level,"ax",%progbits
.align 2
.global pncm_usb_sync_log_level
.type pncm_usb_sync_log_level,%function
pncm_usb_sync_log_level:
    cmn r7,#50
    bne .Lsync_error
    ldr r2,[sp,#0x2c]             @ event wait -> buffer read
    ldr r3,=(0x100ce664 + PN_SYNC_DELTA)
    cmp r2,r3
    bne .Lsync_error
    ldr r2,[sp,#0x34]             @ original 62,000 ms receive budget
    ldr r3,=62000
    cmp r2,r3
    ldreq r2,[sp,#0x48]
    cmpeq r2,r3
    bne .Lsync_error
    ldr r2,[sp,#0x54]             @ buffer read -> TI_NN_CH_Read
    ldr r3,=(0x100cc244 + PN_SYNC_DELTA)
    cmp r2,r3
    bne .Lsync_error
    ldr r2,[sp,#0x84]             @ channel read -> sync next-command loop
    ldr r3,=(0x100c9bbc + PN_SYNC_DELTA)
    cmp r2,r3
    bne .Lsync_error
    ldr r2,[sp,#0x1c]             @ receiver's saved queue pointer
    ldr r3,[sp,#0x4c]
    cmp r2,r3
    bne .Lsync_error
    tst r2,#3
    bne .Lsync_error
    sub r3,r2,#0x10000000
    cmp r3,#PN_SYNC_RAM
    bhs .Lsync_error
    add r3,r3,#0x1c
    cmp r3,#PN_SYNC_RAM
    bhi .Lsync_error
    ldrh r3,[r2]                  @ exact live buffer and matching event
    ldr r0,=0xf1cb
    cmp r3,r0
    ldreq r3,[r2,#0x10]
    cmpeq r3,r4
    ldrheq r3,[r2,#4]
    cmpeq r3,#0                   @ no unread data while holding mutex
    moveq r0,#3                   @ native INFO
    beq .Lsync_resume
.Lsync_error:
    mov r0,#1
.Lsync_resume:
    cmn r7,#50                    @ original flags at the replaced MOV
    ldr pc,=(0x100d1db0 + PN_SYNC_DELTA)
.ltorg
.size pncm_usb_sync_log_level,.-pncm_usb_sync_log_level
