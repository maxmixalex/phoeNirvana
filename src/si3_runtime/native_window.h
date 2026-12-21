/* SPDX-License-Identifier: MIT */
#ifndef PNSG_NATIVE_WINDOW_H
#define PNSG_NATIVE_WINDOW_H
#include <stdint.h>

/* Shared by the native and private mappings. The first six words are an
 * assembly ABI. No kernel task, lock or event field is written here. */
struct pnsg_window_state {
    uint32_t enabled, native_sp, native_ttbr, native_domain, native_control;
    uint32_t owner, old_preemption, old_if;
    uint32_t begins, windows, context_failures, declined;
};
extern volatile struct pnsg_window_state pnsg_window;
uint32_t pnsg_window_begin(void);
int pnsg_window_end(void);
void pnsg_window_native(void);
#ifdef PN_CM31_GUARD_MARKER
int pnsg_guard_power(void);
#endif
void pnsg_window_yield(void);
int pnsg_enter_windows(volatile struct pnsg_request *);
#endif
