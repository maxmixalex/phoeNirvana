/* SPDX-License-Identifier: MIT */
/* Exact WS_IO_StreamListen log call, after its error-name lookup. The original
 * caller keeps its listener in r4 and the canonical error-name argument at
 * sp+8. DestroyStream sets listener+8 to 2 before joining this thread; running
 * listeners use 3. Only an already-closing listener reporting the exact -4
 * disconnect name changes from ERROR to INFO. Unexpected disconnects while
 * running, other errors and all arguments/cleanup retain the original path.
 * The tail call restores the incoming stack, r12, lr and CPSR exactly. */
#define NEST_ASM_LITERAL_(x) #x
#define NEST_ASM_LITERAL(x) NEST_ASM_LITERAL_(x)
__attribute__((naked,noinline,target("arm"))) void pnnest_cm24_stream_log(void) {
    __asm__ volatile(
#if !defined(PN_GUEST_CAS) || PN_GUEST_CAS
#define PN_STREAM_DISCONNECT "0x10b1cfa8"
#else
#define PN_STREAM_DISCONNECT "0x10ab4968"
#endif
        "push {r12, lr}\n"
        "mrs lr, cpsr\n"
        "push {lr}\n"
        "cmp r0, #1\n"
        "bne 1f\n"
        "ldr r12, [sp, #20]\n"
        "ldr lr, =" PN_STREAM_DISCONNECT "\n"
        "cmp r12, lr\n"
        "bne 1f\n"
        "ldr r12, [r4, #8]\n"
        "cmp r12, #2\n"
        "moveq r0, #3\n"
        "1: pop {lr}\n"
        "msr cpsr_fsxc, lr\n"
        "pop {r12, lr}\n"
#undef PN_STREAM_DISCONNECT
        "ldr pc, =" NEST_ASM_LITERAL(PNG_LOG_SYSTEM_VAARG) "\n");
}
#undef NEST_ASM_LITERAL
#undef NEST_ASM_LITERAL_
