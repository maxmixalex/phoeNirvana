/* Common-TTBR success continuation of the bounded legacy erase loop.
 * Entry is B, not BL: even the incoming LR remains unchanged. No private
 * callback or direct MMIO. Failed/short fwrite never reaches this hook.
 */
.syntax unified
.cpu arm926ej-s
.arm
.section .text.pnlog_progress,"ax",%progbits
.global pnlog_progress
.type pnlog_progress,%function
pnlog_progress:
    push {r0-r3, ip, lr}
    bl 0x10338ee4
    pop {r0-r3, ip, lr}
    cmp r4, #0
    b 0x114fa190
.size pnlog_progress, .-pnlog_progress
.section .note.GNU-stack,"",%progbits
