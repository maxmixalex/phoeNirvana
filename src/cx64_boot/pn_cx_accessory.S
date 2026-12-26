/* SPDX-License-Identifier: MIT
 * Four active-low WLAN slot queries. Request the same pin and operation as
 * the native client, but propagate errors instead of mapping a missing GPIO
 * service to "pin low". Other GPIO clients retain their existing semantics.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_accessory
.type pn_cx_accessory, %function
pn_cx_accessory:
    push {r4, lr}
    sub sp, sp, #40
    ldr r2, =1007
    mov r3, #0
    stm sp, {r2, r3}
    str r0, [sp, #12]
    mov r0, sp
    bl pn_gpio_dispatch
    cmp r0, #0
    ldrbeq r0, [sp, #12]
    add sp, sp, #40
    pop {r4, pc}
.ltorg
.size pn_cx_accessory, .-pn_cx_accessory
.section .note.GNU-stack,"",%progbits
