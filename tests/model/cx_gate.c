/* This caller runs under a guest MMU view with no resident pages or MMIO.
 * Only the 16 KiB SI-3 gateway remains mapped across the ARM926 switch. */
#include "cx_disk_link.h"
#include "gateway.h"
#include "pnvb_block.h"
#include "selection.h"

extern int pnsi_model_transfer(void*, uint32_t, uint32_t, void*, uint32_t);
extern int pnsg_shutdown(void);
extern volatile uint32_t pnsg_calls, pnsg_fault, pnsg_busy, pnsg_closed;
extern volatile uint32_t pnsi_sectors;

#define RESULT ((volatile uint32_t*)0x13310000)
#define BUFFER ((uint8_t*)0x13320000)
#define EXPECT ((const uint8_t*)0x13330000)
#define CHECK(s, expr)                                                                             \
    do {                                                                                           \
        RESULT[0] = (s);                                                                           \
        if (!(expr))                                                                               \
            return;                                                                                \
    } while (0)

int bind_before_mapping(void) {
    return pn_cx_bind_named_disk((uint8_t*)PACKED, pn_cx_layout.bytes, &pn_cx_layout, selected_disk,
                                 SELECTED_LAUNCHER, SELECTED_NAME);
}

static int guest_context(void) {
    unsigned table, domains, control;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0\n mrc p15,0,%1,c3,c0,0\n mrc p15,0,%2,c1,c0,0"
                     : "=r"(table), "=r"(domains), "=r"(control));
    return (table & ~0x3fffu) == 0x13400000 && domains == 1 && (control & 0x301) == 0x101;
}

void run_test(void) {
    pnvb_device disk;
    uint32_t n = pnsi_sectors;
    CHECK(1, guest_context() && n >= 16 && n == pnsg_config.sectors);
    CHECK(2, !pnvb_init(&disk, pnsi_model_transfer, 0, n, (uintptr_t)BUFFER,
                        (uintptr_t)BUFFER + 8192));
    CHECK(3, !pnvb_bind(&disk) && !pnvb_fx_open(0, 0, 0) && guest_context());
    CHECK(4, !pnvb_fx_io(0, 0, BUFFER, 4, 1) && guest_context());
    for (unsigned i = 0; i < 8192; ++i)
        CHECK(5, BUFFER[i] == EXPECT[i]);
    if (!EXPECT[16384]) {
        for (unsigned i = 0; i < 8192; ++i)
            BUFFER[i] = EXPECT[8192 + i];
        CHECK(6, !pnvb_fx_io(0, n - 8, BUFFER, 4, 0) && guest_context());
        CHECK(7, !pnvb_fx_ioctl(0, 0x5103, 0) && guest_context());
    }
    for (unsigned i = 0; i < 8192; ++i)
        BUFFER[i] = 0;
    CHECK(8, !pnvb_fx_io(0, n - 8, BUFFER, 4, 1) && guest_context());
    for (unsigned i = 0; i < 8192; ++i)
        CHECK(9, BUFFER[i] == EXPECT[8192 + i]);
    CHECK(10, !pnvb_fx_close(0) && guest_context());
    CHECK(11, !pnsg_shutdown() && guest_context());
    CHECK(12, !pnsg_fault && !pnsg_busy && pnsg_closed && pnsg_calls == (EXPECT[16384] ? 5u : 7u));
    RESULT[1] = pnsg_calls;
    RESULT[2] = disk.reads;
    RESULT[3] = disk.writes;
    RESULT[4] = disk.syncs;
    RESULT[0] = 100;
}
