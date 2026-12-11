.syntax unified
.cpu arm926ej-s
.arm
.section .text.syscalls.install,"ax",%progbits
.macro syscall name, number
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \number
    pop {r4,pc}
.size \name,.-\name
.endm
/* Same public ABI entries as legacy resource_prepare.c; no unlink/rmdir. */
syscall pn_fwrite,2
syscall pn_control_irqs,14
syscall pn_mkdir,15
syscall pn_rename,20
syscall pn_show_dialog,30
syscall pn_errno_addr,61
syscall pn_ferror,74
.section .note.GNU-stack,"",%progbits
