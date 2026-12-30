/* SPDX-License-Identifier: MIT
 * The ARM926 host has moved to SRAM. No access to stock I/O from this point.
 */
#include "pn_cx_flat.h"
#include "cx_capture_power.h"
#include "cx_disk_link.h"
#include "pn_compressed_launch.h"
#include "pn_cx64_decode.h"
#include "pn_decoder_animation.h"
#include "pn_stage_record.h"
#include "pn_watchdog_reset.h"
#include "transfer.h"
#include <stdint.h>
#include <string.h>
extern const unsigned char pn_compressed_final_begin[], pn_compressed_final_end[];
extern int pn_cm_decode_cached(const void*, uint32_t, void*, uint32_t);
extern uint32_t pn_compressed_icache_enable(void);
extern void pn_compressed_icache_restore(uint32_t);

#ifdef PN_WARM
#include "warm_layout.h"
#define CX_EXTRA PW_BYTES
#else
#define CX_EXTRA 0
#endif
#define DECODE_TABLE 0x11840000u
_Static_assert(PNCP_OUTPUT_BASE + CX_MAX_LENGTH < DECODE_TABLE, "temporary table");
_Static_assert(CX_RESIDENT + PN_CX_NEST_OFFSET + 528 <= CX_LENGTH, "authority range");
_Static_assert(PNNEST_RETAINED_ADDRESS + PNNEST_RETAINED_BYTES <= CX_RAM + CX_LENGTH,
               "retained handoff range");
_Static_assert(DISK_COUNT_AT <= CX_LENGTH - 4 && GATE_COUNT_AT <= CX_LENGTH - 4, "sector fields");

static struct cx_transfer transfer;

uint32_t pn_cx_selected_os(void) {
    return transfer.os_id;
}

/* The old host is gone, so all SDRAM except the live display and unread
 * input can now be reused. Move colliding blocks out of the destination
 * before gathering. A 64 MiB host has 256 aligned slots. At most 128 slots
 * touch an input block, 64 the destination, and two the live framebuffer. */
static int free_slot(uintptr_t slot, uint32_t dest, uint32_t bytes, uint32_t fb) {
    if (cx_intersects(slot, CX_BLOCK, dest, bytes) || cx_intersects(slot, CX_BLOCK, fb, CX_PIXELS))
        return 0;
    for (unsigned i = 0; i < transfer.count; ++i)
        if (cx_intersects(slot, CX_BLOCK, (uintptr_t)transfer.part[i].data, transfer.part[i].size))
            return 0;
    return 1;
}

static uint32_t gather(uint32_t bytes) {
    unsigned count = transfer.count;
    if (count != 1 && count != (bytes + CX_BLOCK - 1) / CX_BLOCK)
        pn_watchdog_reset_original();
    for (unsigned i = 0; i < count; ++i) {
        struct cx_stage* c = &transfer.part[i];
        unsigned n = i + 1 == count ? bytes - i * CX_BLOCK : CX_BLOCK;
        uintptr_t a = (uintptr_t)c->data;
        if (c->size != n || a < CX_RAM || a > CX_TOP - n || (a & 4095u))
            pn_watchdog_reset_original();
    }
    if (count == 1)
        return (uintptr_t)transfer.part[0].data;
    uint32_t fb = *(volatile const uint32_t*)0xc0000010u;
    uint32_t dest = cx_intersects(PNCP_INPUT_BASE, bytes, fb, CX_PIXELS) ? CX_RAM : PNCP_INPUT_BASE;
    for (unsigned i = 0; i < count; ++i) {
        struct cx_stage* c = &transfer.part[i];
        if (!cx_intersects(dest, bytes, (uintptr_t)c->data, c->size))
            continue;
        uintptr_t slot = CX_RAM;
        while (slot < CX_TOP && !free_slot(slot, dest, bytes, fb))
            slot += CX_BLOCK;
        if (slot == CX_TOP)
            pn_watchdog_reset_original();
        memmove((void*)slot, c->data, c->size);
        c->data = (void*)slot;
    }
    for (unsigned i = 0; i < count; ++i)
        memmove((void*)(dest + i * CX_BLOCK), transfer.part[i].data, transfer.part[i].size);
    return dest;
}

static int bind_guest(const struct cx_bindings* b) {
    uint8_t* base = (void*)CX_RAM;
    uint8_t* resident = base + CX_RESIDENT;
    uint32_t* disk = (void*)(base + DISK_COUNT_AT);
    uint32_t* gate = (void*)(base + GATE_COUNT_AT);
    if (*disk != GATE_SECTORS || *gate != GATE_SECTORS || pn_cx_layout.bytes < 152 ||
        pn_cx_layout.bytes > CX_RECORD_OFFSET - CX_RESIDENT ||
        pn_cx_layout.identity > pn_cx_layout.bytes - sizeof(b->identity) ||
        pn_cx_layout.path > pn_cx_layout.bytes - sizeof(b->path))
        return 0;
    for (unsigned i = 0; i < sizeof(b->identity); ++i)
        if (resident[pn_cx_layout.identity + i] != pn_cx_layout.initial[i])
            return 0;
    *disk = *gate = b->sectors;
    memcpy(resident + pn_cx_layout.identity, b->identity, sizeof(b->identity));
    memcpy(resident + pn_cx_layout.path, b->path, sizeof(b->path));
    memcpy(resident + PN_CX_NEST_OFFSET, b->authority, sizeof(b->authority));
    memcpy((void*)PNNEST_RETAINED_ADDRESS, &b->nest, sizeof(b->nest));
    memcpy(base + CX_POWER_ID_OFFSET - 4u, &b->board_revision, sizeof(b->board_revision));
    memcpy(base + CX_POWER_ID_OFFSET, &b->platform, sizeof(b->platform));
    memcpy(base + CX_ADC, &b->adc, sizeof(b->adc));
    memcpy(base + CX_PANEL, &b->panel, sizeof(b->panel));
    memcpy(base + CX_RECORD_OFFSET, b->records, sizeof(b->records));
    return 1;
}

__attribute__((noreturn)) void pn_compressed_sram_main(uint32_t source, uint32_t bytes,
                                                       uint32_t model) {
    uint32_t n = (uint32_t)(pn_compressed_final_end - pn_compressed_final_begin);
    if (!cx_input(bytes) || source < CX_RAM || source > CX_TOP - sizeof(transfer) ||
        (source & 4095u) || model != 1 || !n || n > PN_BOOT_CONTEXT_DRAM - PN_FINAL_TRAMPOLINE)
        pn_watchdog_reset_original();
    memcpy(&transfer, (const void*)source, sizeof(transfer));
    /* The CX slot is first probed here, under physical addressing. It is
     * optional and has no bearing on the success or failure of launch. */
    if (pn_stage_begin())
        pn_stage_note(PN_STAGE_SRAM_BSS_READY, bytes, source);
    uint32_t control = pn_compressed_icache_enable();
    if ((transfer.trailing && transfer.trailing != PNND_RESOURCE_BYTES) ||
        transfer.resource > transfer.trailing || !cx_input(bytes + transfer.trailing + CX_EXTRA))
        pn_watchdog_reset_original();
    uint32_t total = bytes + transfer.trailing + CX_EXTRA;
    pnda_move_input(gather(total), total);
    const uint32_t* header = (const void*)PNCP_INPUT_BASE;
    if ((header[4] != CX_LENGTH && header[4] != CX_MAX_LENGTH) || header[27] != model ||
        !pnda_begin())
        pn_watchdog_reset_original();

    /* Same transient L1 and cached ARM decoder as CM, with CX bounds.
     * The live decoder framebuffer is in section 128, uncached. */
    volatile uint32_t* table = (void*)DECODE_TABLE;
    for (unsigned i = 0; i < 4096; ++i)
        table[i] = 0;
    for (unsigned i = CX_RAM >> 20; i < CX_TOP >> 20; ++i)
        table[i] = (i << 20) | ((i == 0x118 || i == 0x128) ? 0x412u : 0x41eu);
    table[0xa40] = 0xa400041eu;
    table[0x900] = 0x90000412u;
    table[0xc00] = 0xc0000412u;
    pn_stage_note(PN_STAGE_LZMA, bytes, header[4]);
    int rc = pn_cm_decode_cached(header, bytes, (void*)CX_RAM, header[4]);
    if (rc || !bind_guest(&transfer.bindings) || !pnda_handoff()) {
        pn_stage_failure(rc ? PN_STAGE_ERROR_DECODE : PN_STAGE_ERROR_RUNTIME_BINDING, rc, bytes);
        pn_watchdog_reset_original();
    }
    /* The optional file follows the compressed data, outside its history.
     * Populate the same empty slot formerly filled by the REL reader. */
    if (transfer.resource == PNND_RESOURCE_BYTES)
        memcpy((void*)PNND_STAGE_ADDRESS, (const void*)(PNCP_INPUT_BASE + bytes),
               PNND_RESOURCE_BYTES);
    *(uint32_t*)PNND_STAGE_SIZE = transfer.resource;
#ifdef PN_WARM
    uint8_t* record = (void*)pw_address(header[4]);
    memcpy(record, (const void*)(PNCP_INPUT_BASE + total - PW_BYTES), PW_BYTES);
    memcpy(record + PW_DATA + PW_CONTEXT, (const void*)PN_BOOT_CONTEXT_SRAM, PN_BOOT_CONTEXT_BYTES);
    *(uint32_t*)0x116b6838u = ((uint32_t)record + 0x9000u) | 0xau;
    memcpy(record + PW_DATA + PW_CONTEXT + 2048, &transfer.bindings, sizeof(transfer.bindings));
    _Static_assert(sizeof(transfer.bindings) <= 3072, "board state");
#endif
    pn_compressed_icache_restore(control);
    memcpy((void*)PN_FINAL_TRAMPOLINE, pn_compressed_final_begin, n);
    memcpy((void*)PN_BOOT_CONTEXT_DRAM, (const void*)PN_BOOT_CONTEXT_SRAM, PN_BOOT_CONTEXT_BYTES);
    pn_stage_note(PN_STAGE_FINAL_COPY_READY, CX_TOP, CX_RAM);
    __asm__ volatile("mov r0,#0\n mcr p15,0,r0,c7,c10,4\n mcr p15,0,r0,c7,c7,0\n" ::
                         : "r0", "memory");
    ((void (*)(uint32_t, uint32_t))(uintptr_t)PN_FINAL_TRAMPOLINE)(CX_TOP, CX_RAM);
    __builtin_unreachable();
}
