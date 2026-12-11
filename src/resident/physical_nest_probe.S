/* SPDX-License-Identifier: MIT — isolated controller-model diagnostic. */
.syntax unified
.cpu arm926ej-s
.arm
.global pnr_phys_start
.global pnr_phys_stop
.text
pnr_phys_start:
    ldr sp, =0x11100000
    bl pnr_nest_physical_probe
pnr_phys_stop:
    b pnr_phys_stop
