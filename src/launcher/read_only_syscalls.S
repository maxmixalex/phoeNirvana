/* SPDX-License-Identifier: MIT
 * Only the extra public Ndless ABI entries already retained in the old
 * ordinary loader. The normal fopen/read/close/allocate stubs remain start.S.
 */
.syntax unified
.cpu arm926ej-s
.arm
.section .text.syscalls.extra,"ax",%progbits
.macro syscall name, number
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \number
    pop {r4,pc}
.size \name,.-\name
.endm
syscall pn_control_irqs,14
syscall pn_show_dialog,30
syscall pn_ferror,74
#ifdef PN_PAIRED_DECODE
syscall pn_fseek,33
#endif
#ifdef PN_DISK_FAMILY
syscall pn_fwrite,2
syscall pn_mkdir,15
syscall pn_rmdir,16
syscall pn_unlink,19
syscall pn_rename,20
syscall pn_errno_addr,61
syscall pn_touchpad_read,75
#ifdef PN_UNIFIED
/* Public Ndless PCFD operations, distinct from stdio FILE pointers. */
syscall pn_nu_open,90
syscall pn_nu_close,91
syscall pn_nu_truncate,92
#endif
/* Three-button dialogs have six stacked arguments. Preserve their
 * positions at SP while Ndless owns r4 and lr. */
.global pn_choice3
.type pn_choice3,%function
pn_choice3:
    push {r4-r8,lr}
    add ip,sp,#24
    ldm ip,{r4-r8,lr}
    push {r4-r8,lr}
    swi 94
    add sp,sp,#24
    pop {r4-r8,pc}
.size pn_choice3,.-pn_choice3
#endif
.section .note.GNU-stack,"",%progbits
