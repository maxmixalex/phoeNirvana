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

#ifdef PN_LOG_SKIP_ERASED
/* AAPCS entry replacement, with no separate prepared or FILE state.
 * The original creation path must extend a newly opened zero-length file;
 * it must not interpret a short initial read as an already erased page.
 */
.section .text.pnlog_erase_entry,"ax",%progbits
.global pnlog_erase_entry
.type pnlog_erase_entry,%function
pnlog_erase_entry:
    ldr ip, =0x114fb640
    ldr ip, [ip]
    cmp ip, #0
    bne pnlog_erase_prepared
    /* Exact original first instruction, followed by its original body. */
    push {r4-r7, lr}
    b 0x114fa0e4
.size pnlog_erase_entry, .-pnlog_erase_entry
.ltorg
#endif
.section .note.GNU-stack,"",%progbits
