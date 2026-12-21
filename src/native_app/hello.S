/* SPDX-License-Identifier: MIT
 * Minimal standalone Ndless PRG. Uses only the public show_dialog_box
 * syscall (same ABI as pn_show_dialog). No system probing, files or hooks.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.ascii "PRG\0"
push {r4-r6,lr}
mov r0,#0
adr r1,title
adr r2,body
adr r3,style
sub sp,sp,#8
str r3,[sp]
str r0,[sp,#4]
mov r3,sp
swi 30
add sp,sp,#8
mov r0,#0
pop {r4-r6,pc}
style: .asciz "DLG"
.balign 4
title: .short 'p','h','o','e','N','i','r','v','a','n','a',0
body: .short 'N','d','l','e','s','s',' ','i','s',' ','r','u','n','n','i','n','g','.',0
