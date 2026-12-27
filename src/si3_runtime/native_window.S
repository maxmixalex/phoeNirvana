/* SPDX-License-Identifier: MIT */
.syntax unified
.arm
#ifdef PN_SPLIT_GATE
.section .pn_irq_text,"ax",%progbits
#else
.text
#endif
.align 2
#if (defined(PN_CM31_GUARD_MARKER) || defined(PN_SPLIT_GATE)) && defined(PN_SI34_NATIVE_WINDOWS)
#define PN_WINDOW_RX
/* ARM926 VIVT: keep both caches off while replacing the translation.
 * All intervening instructions and literal loads live in the shared,
 * identity-mapped gateway. Invalidate I after the TLB switch, before
 * restoring the destination c1. Taken branches discard prefetched code. */
.macro flush_private
 /* Write back and invalidate before either a return or a temporary
  * handoff. The incoming address space can use the same virtual
  * addresses for unrelated RAM. No loads/stores between here and
  * disabling D. IRQ and FIQ remain masked until the switch is over. */
.Lflush\@: mrc p15,0,pc,c7,c14,3
 bne .Lflush\@
.endm
.macro uncached control
 bic r1,\control,#0x1000
 bic r1,r1,#4
 mcr p15,0,r1,c1,c0,0
 b .Loff\@
.Loff\@:
.endm
#endif
.global pnsg_enter_windows
.type pnsg_enter_windows,%function
pnsg_enter_windows:
 push {r4-r11,lr}
 mrs r4,cpsr
 orr r1,r4,#0xc0
 msr cpsr_c,r1
 mov r5,sp
 mrc p15,0,r6,c2,c0,0
 bic r6,r6,#0x3f00
 bic r6,r6,#0xff
 mrc p15,0,r7,c3,c0,0
 mrc p15,0,r8,c1,c0,0
 ldr r9,=pnsg_window
 str r5,[r9,#4]
 str r6,[r9,#8]
 str r7,[r9,#12]
 str r8,[r9,#16]
 ldr r9,=pnsg_config
 mov r10,#0
1: mrc p15,0,pc,c7,c14,3
 bne 1b
 mcr p15,0,r10,c7,c10,4
#ifndef PN_WINDOW_RX
 mcr p15,0,r10,c7,c5,0
#endif
#ifdef PN_WINDOW_RX
 mov r1,r8
#else
 bic r1,r8,#4
 bic r1,r1,#0x1000
#endif
 bic r1,r1,#0x300
 orr r1,r1,#0x200
#ifdef PN_WINDOW_RX
 mov r2,r1
 uncached r2
#else
 mcr p15,0,r1,c1,c0,0
#endif
 ldr r1,[r9,#4]
 mcr p15,0,r1,c2,c0,0
 mov r1,#1
 mcr p15,0,r1,c3,c0,0
 mcr p15,0,r10,c8,c7,0
#ifdef PN_WINDOW_RX
 mcr p15,0,r10,c7,c5,0
 /* Only the private RAM bank has WB pages. Device and gateway
  * pages have C=B=0. Honour both of the caller's cache enables. */
.global pnsg_cm31_ram_enable
pnsg_cm31_ram_enable:
.global pnsg_cm31_rx_enable
pnsg_cm31_rx_enable:
 mcr p15,0,r2,c1,c0,0
#endif
 b 2f
2: ldr sp,[r9,#8]
 ldr r12,[r9,#12]
 blx r12
#ifdef PN_CM31_MOUNT_STATS
 /* Read private resident state only while the private table and stack are
  * still active. The helper returns the exact original failure code. */
 cmp r0,#0
 blne pnsg_mount_failure
#endif
#ifdef PN_WINDOW_RX
 flush_private
#endif
 mcr p15,0,r10,c7,c10,4
#ifdef PN_WINDOW_RX
 mrc p15,0,r1,c1,c0,0
 uncached r1
#else
 mcr p15,0,r10,c7,c5,0
#endif
 mcr p15,0,r6,c2,c0,0
 mcr p15,0,r7,c3,c0,0
 mcr p15,0,r10,c8,c7,0
#ifdef PN_WINDOW_RX
 mcr p15,0,r10,c7,c5,0
#endif
 mcr p15,0,r8,c1,c0,0
 b 3f
3: mov sp,r5
 msr cpsr_c,r4
 pop {r4-r11,pc}
.size pnsg_enter_windows,.-pnsg_enter_windows

.align 2
.global pnsg_window_yield
.type pnsg_window_yield,%function
pnsg_window_yield:
 /* The private caller's entire register set survives this void callback.
  * IRQ remains masked until the native C boundary has checked ownership. */
 push {r0-r12,lr}
 ldr r9,=pnsg_window
 ldr r0,[r9]
#ifdef PN_IRQ_PROBE
 bl pnsg_window_due
#else
 cmp r0,#0
#endif
 beq 8f
 mrs r4,cpsr
 mov r5,sp
 mrc p15,0,r6,c2,c0,0
#ifdef PN_WINDOW_RX
 bic r6,r6,#0x3f00
 bic r6,r6,#0xff
#endif
 mrc p15,0,r7,c3,c0,0
 mrc p15,0,r8,c1,c0,0
 mov r10,#0
#ifdef PN_WINDOW_RX
 flush_private
#endif
 mcr p15,0,r10,c7,c10,4
#ifdef PN_WINDOW_RX
 uncached r8
#else
 mcr p15,0,r10,c7,c5,0
#endif
 ldr r0,[r9,#8]
 mcr p15,0,r0,c2,c0,0
 ldr r0,[r9,#12]
 mcr p15,0,r0,c3,c0,0
 mcr p15,0,r10,c8,c7,0
 ldr r0,[r9,#16]
#ifdef PN_WINDOW_RX
 mcr p15,0,r10,c7,c5,0
#endif
 mcr p15,0,r0,c1,c0,0
 b 4f
4: ldr sp,[r9,#4]
 /* pnsg_enter saves nine registers: align below its untouched frame. */
 sub sp,sp,#4
 bl pnsg_window_native
5: mrc p15,0,pc,c7,c14,3
 bne 5b
 mcr p15,0,r10,c7,c10,4
#ifdef PN_WINDOW_RX
 uncached r8
#else
 mcr p15,0,r10,c7,c5,0
 mcr p15,0,r8,c1,c0,0
#endif
 mcr p15,0,r6,c2,c0,0
 mcr p15,0,r7,c3,c0,0
 mcr p15,0,r10,c8,c7,0
#ifdef PN_WINDOW_RX
 mcr p15,0,r10,c7,c5,0
 mcr p15,0,r8,c1,c0,0
#endif
 b 6f
6: mov sp,r5
 msr cpsr_c,r4
8: pop {r0-r12,pc}
.size pnsg_window_yield,.-pnsg_window_yield

#ifdef PN_IRQ_PROBE
 /* The resident's completion points vastly outnumber native interrupts.
  * Only read masked IRQ/FIQ status, never the VIC vector (it acknowledges
  * an interrupt). Keep a periodic path for mount watchdog and animation.
  * Called after saving the complete private context. Return Z if idle. */
.section .pn_gate_aux,"ax",%progbits
.align 2
pnsg_window_due:
 cmp r0,#0
 bxeq lr
#ifdef PN_CM31_GUARD_MARKER
 /* The native CM owner must retain EVERY emergency charger veto.
  * This byte is its actual output latch. It cannot be enabled inside
  * the private window. No GPIO is written or acknowledged here. */
 mov r1,#0x90000000
 ldrb r2,[r1,#0x154]
 tst r2,#8
 bxne lr
#endif
 mov r1,#0xdc000000
 ldr r0,[r1]
 ldr r2,[r1,#4]
 orrs r0,r0,r2
 ldr r1,=0x900d0024
 ldr r1,[r1]
 bne .Lservice
 ldr r2,.Llast
 sub r2,r2,r1
 mov r2,r2,lsl #16
 cmp r2,#0x01000000      /* 256 ticks at 32768 Hz, including wrap */
 movlo r0,#0
 movhs r0,#1
 cmp r0,#0
 bxeq lr
.Lservice:
 str r1,.Llast
 bx lr
.Llast:
 .word 0
.ltorg
#endif
.section .note.GNU-stack,"",%progbits
