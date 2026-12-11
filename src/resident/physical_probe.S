/* Standalone original3.1 component investigation, never a boot/installer path.
 * All instructions run on the calculator model's single CPU. No host callback
 * supplies a file, allocation, lock, board ID, controller read or NTM result.
 * The prefix is supplied from independently verified original3.1 options.
 * Existing heap/lock/driver handles from the source snapshot are never reused.
 */
.syntax unified
.cpu arm926ej-s
.arm
.global pnr_phys_start
.global pnr_phys_stop
.global pnr_phys_deny_format
.text
pnr_phys_start:
    ldr sp, =0x11100000
    ldr r4, =0x110e0300
    ldr r0, =0x33594850
    str r0, [r4]
    mov r0, #1
    str r0, [r4, #4]
    ldr ip, =PNR_RESET
    blx ip
    str r0, [r4, #8]
    cmp r0, #0
    bne pnr_phys_stop
    ldr r0, =PNR_PREFIX_BYTES
    ldr ip, =0x1036f694
    blx ip
    ldr r0, =0x110e0000
    ldr r1, =0x110e0100
    str r1, [r0]
    mov r0, r1
    mov r1, #0
    ldr ip, =0x10370de4
    blx ip
    str r0, [r4, #12]
    cmp r0, #0
    bne pnr_phys_stop
    mov r0, #2
    str r0, [r4, #4]
    ldr r0, =0x110e0000
    ldr r1, =PNR_SECOND_ARG
    ldr ip, =PNR_PHYSICAL_ENTRY
    blx ip
#if PNR_STAGE >= 3
    str r0, [r4, #32]
    cmp r0, #0
    beq pnr_phys_done
    mov r5, r0
    ldr r0, =0x110e0400
    ldr r1, =0x110e0500
    str r1, [r0]
    ldr r2, =0x110e0100
    str r2, [r1, #0x10]
    ldr r2, =PNR_DISK_OPT78
    str r2, [r1, #0x78]
    ldr r2, =PNR_DISK_OPT7C
    str r2, [r1, #0x7c]
    ldr r2, =PNR_DISK_OPT80
    str r2, [r1, #0x80]
    ldr r2, =PNR_DISK_OPT84
    strh r2, [r1, #0x84]
    ldr r2, [r5, #0x20]
    str r2, [r1, #0x1c]
    sub sp, sp, #8
    str r2, [sp]
    mov r1, r5
    mov r2, #0
    mov r3, #0
    ldr ip, =0x1037c2c0
    blx ip
    add sp, sp, #8
    str r0, [r4, #36]
    cmp r0, #0
    beq pnr_phys_done
    ldr r1, =0x110e0500
    str r0, [r1, #8]
#if PNR_STAGE >= 4
    ldr ip, =0x10373f8c
    blx ip
    str r0, [r4, #40]
    ldr r1, =0x110e0500
    str r0, [r1, #0xc]
#if PNR_STAGE >= 5
    cmp r0, #0
    beq pnr_phys_done
    mov r5, r0
    ldr ip, =0x103731a4
    blx ip
    str r0, [r4, #44]
    cmp r0, #0
    beq pnr_phys_done
    lsl r1, r0, #21
    cmp r1, #0
    bne pnr_phys_failure
    lsr r1, r0, #11
    ldr r0, =0x110e0534
    ldr ip, =0x1037e1fc
    blx ip
    str r0, [r4, #48]
    cmp r0, #1
    bne pnr_phys_failure
    ldr r0, =0x110e0500
    mov r1, #2048
    str r1, [r0, #0x28]
    ldr r1, =0x110e0800
    str r0, [r1, #8]
    ldr r0, =0x10bbeebc
    str r1, [r0]
    ldr r0, =0x10bbeb9c
    ldr r1, =0x10370274
    str r1, [r0]
    ldr r1, =0x1037031c
    str r1, [r0, #4]
    ldr r1, =0x103703f8
    str r1, [r0, #8]
    ldr r1, =0x103704f4
    str r1, [r0, #12]
    ldr r1, =0x103706d4
    str r1, [r0, #16]
    mov r1, #1
    str r1, [r0, #24]
    ldr r1, =0x00307866
    str r1, [r0, #36]
    ldr r1, =0x00007866
    str r1, [r0, #40]
    ldr r1, =0x10bbed54
    str r0, [r1, #20]
    ldr r0, =0x110e0900
    str r0, [r1, #16]
    mov r0, #1
    str r0, [r1]
    ldr r0, =0x00307866
    str r0, [r1, #28]
    ldr r0, =0x10bbe804
    mov r1, #1
    str r1, [r0, #12]
    ldr ip, =0x1036d870
    blx ip
    str r0, [r4, #52]
    cmp r0, #0
    bne pnr_phys_failure
    ldr ip, =0x10394e78
    blx ip
    str r0, [r4, #56]
    cmp r0, #0
    bne pnr_phys_failure
    mov r0, #0
    mov r1, #0
    ldr ip, =0x10394f60
    blx ip
    str r0, [r4, #60]
    cmp r0, #0
    bne pnr_phys_failure
#if PNR_STAGE >= 6
    bl pnr_physical_inventory
    cmp r0, #0
    bne pnr_phys_failure
#else
    mov r0, #0
    ldr r1, =pnr_phys_path
    mov r2, #0
    mov r3, #0x100
    ldr ip, =0x10395630
    blx ip
    str r0, [r4, #64]
    cmp r0, #0
    blt pnr_phys_failure
    mov r6, r0
    mov r1, #0
    mov r2, #2
    ldr ip, =0x10395c58
    blx ip
    str r0, [r4, #68]
    cmp r0, #191
    bne pnr_phys_failure
    mov r0, r6
    mov r1, #0
    mov r2, #0
    ldr ip, =0x10395c58
    blx ip
    cmp r0, #0
    bne pnr_phys_failure
    mov r0, r6
    ldr r1, =0x110e2000
    mov r2, #191
    ldr ip, =0x1039577c
    blx ip
    str r0, [r4, #72]
    cmp r0, #191
    bne pnr_phys_failure
    mov r0, r6
    ldr ip, =0x10396164
    blx ip
    str r0, [r4, #76]
    cmp r0, #0
    bne pnr_phys_failure
#endif
    mov r0, r5
#endif
#endif
#endif
pnr_phys_done:
    str r0, [r4, #16]
    mov r0, #3
    str r0, [r4, #4]
    mrs r0, cpsr
    str r0, [r4, #20]
    mrc p15, 0, r0, c1, c0, 0
    str r0, [r4, #24]
pnr_phys_stop:
    b pnr_phys_stop
pnr_phys_failure:
    mov r0, #0
    b pnr_phys_done
pnr_phys_deny_format:
    ldr r1, =0x110e031c
    mov r0, #1
    str r0, [r1]
    mov r0, #0
    bx lr
pnr_phys_path:
    .asciz "A:\\documents\\themes.csv"
