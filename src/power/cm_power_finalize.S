/* The native timer wrapper validates SP against the current task bounds.
 * Keep both timer calls on its native stack. Only the delayed native header
 * builder and our final power leaf run on this owned stack; the caller stack
 * is then immutable from CRC publication through deep entry. Context/SRAM
 * were already saved by 1010723c/1010724c. */
#ifdef PN_POWER_CX
#define PN_HEADER_BUILDER 0x10106f5c
#define PN_CURRENT_TASK 0x11430858
#define PN_DMA_RESUME 0x10040384
#define PN_TIMER_RESET 0x10101548
#define PN_WAKE_CANCEL 0x10105ae4
#define PN_WAKE_QUERY_RETURN 0x10105aa8
#else
#define PN_HEADER_BUILDER 0x10107188
#define PN_CURRENT_TASK 0x1149a060
#define PN_DMA_RESUME 0x10040494
#define PN_TIMER_RESET 0x10101774
#define PN_WAKE_CANCEL 0x10105d10
#define PN_WAKE_QUERY_RETURN 0x10105cd4
#endif
.syntax unified
.arm
.section .text.pn_cm_power_finalize,"ax",%progbits
.global pn_cm_power_finalize
.type pn_cm_power_finalize,%function
pn_cm_power_finalize:
    ldr r3, =__power_stack_top
    str sp, [r3, #-8]
    str lr, [r3, #-12]
    str r0, [r3, #-16]
    sub sp, r3, #16
    ldr ip, =__power_stack_bottom
    ldr r0, =0x5354414b
    str r0, [ip]
    mvn r0, r0
    str r0, [ip, #4]
    ldr ip, =PN_HEADER_BUILDER
    blx ip
.global pn_cm_power_published
pn_cm_power_published:
    ldr r0, [sp]
    bl pn_cm_power_enter
.global pn_cm_power_finalize_return
pn_cm_power_finalize_return:
    /* A rejected final request revokes fastboot before returning. Keep its
     * NZCV/r0/r1 and restore native SP before the wrapper's second timer. */
    mrs r2, cpsr
    ldr ip, =__power_stack_bottom
    ldr r3, [ip]
    ldr ip, =0x5354414b
    cmp r3, ip
    bne .Lstack_fault
    ldr r3, =__power_stack_bottom
    ldr r3, [r3, #4]
    mvn ip, ip
    cmp r3, ip
    bne .Lstack_fault
    msr cpsr_f, r2
    ldr lr, [sp, #4]
    ldr sp, [sp, #8]
    bx lr
.global pn_cm_power_stack_fault
pn_cm_power_stack_fault:
.Lstack_fault:
    ldr ip, =0x90030000
    mov r3, #0
    str r3, [ip]
.global pn_cm_power_stack_halt
pn_cm_power_stack_halt:
.Lhalt:
    b .Lhalt
.size pn_cm_power_finalize, .-pn_cm_power_finalize
.ltorg

.section .text.pn_cm_power_resume_devices,"ax",%progbits
.global pn_cm_power_resume_devices
.type pn_cm_power_resume_devices,%function
pn_cm_power_resume_devices:
    /* The original F4 continuation does not consume incoming r3/ip. Keep
     * real r0, r1/r2, r4-r11, SP/LR and the original CPSR. Every task-stack
     * write follows these complete interval/headroom tests. */
    mrs ip, cpsr
    orr r3, ip, #0xc0
    msr cpsr_c, r3
    and r3, ip, #0x3f
    cmp r3, #0x13
    bne .Lnative_stack_fault
    tst sp, #7
    bne .Lnative_stack_fault
    ldr r3, =PN_CURRENT_TASK
    ldr r3, [r3]
    ldr r3, [r3, #0x24]
    cmp sp, r3
    blo .Lnative_stack_fault
    sub r3, sp, r3
    /* 24 stub + 16 C + 24 Thumb resume + 160 routing + 4 CRC = 228.
     * Require 240 bytes: 8-byte aligned with 12 bytes beyond that maximum. */
    cmp r3, #240
    blo .Lnative_stack_fault
    ldr r3, =PN_CURRENT_TASK
    ldr r3, [r3]
    ldr r3, [r3, #0x28]
    cmp sp, r3
    bhi .Lnative_stack_fault
    sub r3, r3, sp
    cmp r3, #8
    blo .Lnative_stack_fault
    push {r1, r2, r3, r4, ip, lr}
    add r1, sp, #24
    mov r2, lr
    bl pn_cm_power_resume_devices_c
    pop {r1, r2, r3, r4, ip, lr}
    msr cpsr_cf, ip
    ldr pc, =PN_DMA_RESUME
.Lnative_stack_fault:
    ldr r3, =pn_cm_power_state
    mvn ip, #10
    str ip, [r3, #108]
    ldr r3, =0x90030000
    mov ip, #0
    str ip, [r3]
    b pn_cm_power_stack_halt
.size pn_cm_power_resume_devices, .-pn_cm_power_resume_devices
/* Zero-byte identity marker for the exact F0/three-internal-Thumb contract. */
.global pn_cm_power_native_unwind
.type pn_cm_power_native_unwind,%function
.set pn_cm_power_native_unwind,pn_cm_power_resume_devices

.section .text.pn_cm_power_wake_context,"ax",%progbits
.global pn_cm_power_wake_context
.type pn_cm_power_wake_context,%function
pn_cm_power_wake_context:
    mov r0, #3
    b pn_cm_power_wake_query_c
.size pn_cm_power_wake_context, .-pn_cm_power_wake_context

.section .text.pn_cm_power_wake_policy,"ax",%progbits
.global pn_cm_power_wake_policy
.type pn_cm_power_wake_policy,%function
pn_cm_power_wake_policy:
    /* Only the Off handler's 10105ea8 tail branch enters here. Reproduce
     * 10105cc0..10105ccc exactly; Standby keeps its original query. */
    push {r4, r5, lr}
    sub sp, sp, #12
    mov r5, r0
    ldr ip, =PN_TIMER_RESET
    blx ip
    mov r0, #5
    bl pn_cm_power_wake_query_c
    cmp r0, #1
    /* Internal cancel never reaches the native enum comparisons. Both
     * original destinations consume the complete original policy frame. */
    ldreq pc, =PN_WAKE_CANCEL
    ldr pc, =PN_WAKE_QUERY_RETURN
.size pn_cm_power_wake_policy, .-pn_cm_power_wake_policy
.ltorg
