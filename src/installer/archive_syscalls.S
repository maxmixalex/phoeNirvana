.syntax unified
.cpu arm926ej-s
.arm
.section .text.syscalls.archive,"ax",%progbits
.global pn_fflush
.type pn_fflush,%function
pn_fflush:
    push {r4,lr}
    swi 69 /* Public Ndless e_fflush; no private filesystem or NAND entry. */
    pop {r4,pc}
.size pn_fflush,.-pn_fflush
.section .note.GNU-stack,"",%progbits
