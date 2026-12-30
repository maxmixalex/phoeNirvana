/* SPDX-License-Identifier: MIT */
#ifndef PN_WARM_POWER_H
#define PN_WARM_POWER_H
struct cx_bindings;

/* All return one on success. The caller falls back to a stock restart. */
int pw_power_ready(int cx);
int pw_power_commit(int cx, void* context, struct cx_bindings* bindings);
/* Before reusing the old application region, with the private host
 * volume still mounted. Never issue a NAND command at this boundary. */
int pw_usb_drain(void);
/* Physical addresses only. Call once with interrupts and translation off,
 * before reusing guest DMA buffers or overwriting any SRAM. */
int pw_devices_stop(void);
#endif
