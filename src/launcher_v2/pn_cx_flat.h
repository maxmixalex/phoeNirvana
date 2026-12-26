/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_FLAT_H
#define PN_CX_FLAT_H
#define CX_RAM 0x10000000u
#define CX_TOP 0x14000000u
#define CX_LENGTH (23u << 20)
#define CX_ADC 0x0153ff00u
#define CX_RESIDENT 0x01540000u
#define CX_PANEL 0x016c2000u
/* The source survives both the guest copy and the final DRAM trampoline. */
static inline int cx_input(uint32_t address, uint32_t bytes) {
    return bytes == CX_LENGTH && !(address & 4095u) && address >= 0x11801000u &&
           address <= CX_TOP - bytes;
}
#endif
