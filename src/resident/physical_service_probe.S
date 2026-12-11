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
    ldr r0, =59008
    bl pnr_physical31_setup
    str r0, [r4, #12]
    cmp r0, #0
    bne pnr_phys_failure
    mov r0, #2
    str r0, [r4, #4]
    ldr r8, =pnr_physical31_stats
    ldr r0, [r8, #8]
    str r0, [r4, #32]
    ldr r0, [r8, #12]
    str r0, [r4, #36]
    ldr r0, [r8, #16]
    str r0, [r4, #40]
    ldr r0, [r8, #20]
    str r0, [r4, #44]
    ldr r0, [r8, #24]
    str r0, [r4, #84]
    mov r0, #1
    str r0, [r4, #48]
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
#if PNR_STAGE >= 8
    bl pnr_physical_file_probe
    cmp r0, #0
    bne pnr_phys_failure
#else
    ldr r7, =0x110e2000
    bl pnr_phys_read_file
    cmp r0, #0
    bne pnr_phys_failure
    mov r0, #0
    ldr ip, =0x10395004
    blx ip
    str r0, [r4, #88]
    cmp r0, #0
    bne pnr_phys_failure
    mov r0, #0
    bl pnr_physical31_rebuild
    str r0, [r4, #92]
    cmp r0, #0
    bne pnr_phys_failure
    mov r0, #0
    mov r1, #0
    ldr ip, =0x10394f60
    blx ip
    str r0, [r4, #96]
    cmp r0, #0
    bne pnr_phys_failure
    ldr r7, =0x110e3000
    bl pnr_phys_read_file
    cmp r0, #0
    bne pnr_phys_failure
#endif
    ldr r0, [r8, #16]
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
    b pnr_physical31_deny_format
pnr_phys_read_file:
    push {r6, lr}
    mov r0, #0
    ldr r1, =pnr_phys_path
    mov r2, #0
    mov r3, #0x100
    ldr ip, =0x10395630
    blx ip
    str r0, [r4, #64]
    cmp r0, #0
    blt pnr_phys_file_return
    mov r6, r0
    mov r1, #0
    mov r2, #2
    ldr ip, =0x10395c58
    blx ip
    str r0, [r4, #68]
    cmp r0, #191
    bne pnr_phys_file_failed
    mov r0, r6
    mov r1, #0
    mov r2, #0
    ldr ip, =0x10395c58
    blx ip
    cmp r0, #0
    bne pnr_phys_file_return
    mov r0, r6
    mov r1, r7
    mov r2, #191
    ldr ip, =0x1039577c
    blx ip
    str r0, [r4, #72]
    cmp r0, #191
    bne pnr_phys_file_failed
    mov r0, r6
    ldr ip, =0x10396164
    blx ip
    str r0, [r4, #76]
pnr_phys_file_return:
    pop {r6, pc}
pnr_phys_file_failed:
    mvn r0, #0
    b pnr_phys_file_return
pnr_phys_path:
    .asciz "A:\\documents\\themes.csv"
