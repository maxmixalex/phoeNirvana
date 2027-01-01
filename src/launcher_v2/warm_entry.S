/* SPDX-License-Identifier: MIT */
#include "warm_layout.h"
.syntax unified
.arm
.section .warm,"ax",%progbits
.global pw_start
pw_start:
 /* Old three-service callers and older launchers both return to stock
  * on a mixed update. The four-service entry uses the reserved slot. */
 b reject
 b prepare
 b retire
prepare:
 /* Save the guest's stack across the launcher call. The OS scheduler owns
  * the active stack while enabled; do not switch it in the middle of a task. */
 adr ip,pw_start
 push {ip,lr}
 bl pw_prepare
 pop {ip,pc}
reject:
 bx lr
retire:
 /* Never return through the old task stack after relinquishing guest RAM. */
 mrs r2,cpsr
 orr r2,r2,#0xc0
 msr cpsr_c,r2
 adr r1,pw_start
 add sp,r1,#PW_END
 b pw_retired

.global pw_physical
pw_physical:
 /* No guest calls, interrupts or storage after this point. Only enter after
  * a successful release receipt and the power-service stop. */
 mov r2,#0
1: mrc p15,0,pc,c7,c14,3
 bne 1b
 mcr p15,0,r2,c7,c10,4
 mrc p15,0,r3,c1,c0,0
 bic r3,r3,#5
 bic r3,r3,#0x1000
 bic r3,r3,#0x2000
 mcr p15,0,r3,c1,c0,0
 nop
 nop
 nop
 mcr p15,0,r2,c8,c7,0
 mcr p15,0,r2,c7,c7,0
 add sp,r0,#PW_END
 b pw_gather
.section .note.GNU-stack,"",%progbits
