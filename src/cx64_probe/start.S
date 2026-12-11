.syntax unified
.cpu arm926ej-s
.arm
.section .start,"ax",%progbits
.global _start
.type _start,%function
_start:
    push {r4-r12,lr}
    bl pn_main
    pop {r4-r12,pc}
.size _start,.-_start
.section .text.syscalls,"ax",%progbits
.macro syscall name, number
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \number
    pop {r4,pc}
.size \name,.-\name
.endm
syscall pn_fopen,0
syscall pn_fread,1
syscall pn_fclose,3
syscall pn_malloc,5
syscall pn_free,6
syscall pn_control_irqs,14
syscall pn_show_dialog,30
syscall pn_ferror,74
.section .note.GNU-stack,"",%progbits
