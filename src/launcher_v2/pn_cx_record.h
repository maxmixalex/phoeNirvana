/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_RECORD_H
#define PN_CX_RECORD_H
#include <stdint.h>

#define CX_RECORD_OFFSET 0x016c0000u
#define CX_RECORD_BYTES 0x220u
int pn_cx_record_slots(uint8_t* context, uint8_t* records);

/* Both buffers are private to the caller. Supply at least PN_BOOT_CONTEXT_BYTES
 * and 23 MiB, respectively. Call before the stock RAM is moved. */
int pn_cx_record(uint8_t* context, uint8_t* payload);
#endif
