/* SPDX-License-Identifier: MIT */
/* Guard the two public direction/output commands in the native class 18
 * dispatch. The CX II table maps 31/32/33 to bank 5 bits 0/1/2 and
 * selector 40 folds to bit 0 too. All are outside the guest's ownership.
 * Return the same unsupported-selector result as the native public API.
 * All other selectors and commands tail-call the exact native dispatcher. */
/* Absolute contract marker, no run-time memory. Older paired models
 * remain verifiable against their original GPIO boot sequence. */
.global pncm31_early_port_abi
.equ pncm31_early_port_abi, 1
.global pncm31_gpio_dispatch
.type pncm31_gpio_dispatch,%function
pncm31_gpio_dispatch:
    ldr r2,[r1]
    sub r2,r2,#0x3e8
    cmp r2,#2
    cmpne r2,#6
    bne .Lnative_gpio
    ldr r2,[r1,#12]
    cmp r2,#33
    bhi .Linvalid_gpio
    ldr r3,=PN_GPIO_MAP
    ldrb r2,[r3,r2]
    cmp r2,#32
    blo .Lnative_gpio
.Linvalid_gpio:
    mvn r0,#0x70
    str r0,[r1,#8]
    bx lr
.Lnative_gpio:
    ldr pc,=0x10008098
.ltorg
