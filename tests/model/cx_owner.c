/* SPDX-License-Identifier: MIT
 * Model only. END is a trap in the harness, never a return to the stock OS. */
#include "cx_disk_link.h"
#include "gateway.h"
#include "pn_cx_storage.h"
#include "pn_stage_record.h"
#include "pnsc_transaction.h"
#include "selection.h"
#include "stock31_selected.h"

extern int pnsg_shutdown(void);
extern int pnsi_resident_transfer(void*, uint32_t, uint32_t, void*, uint32_t);
extern volatile uint32_t pnsg_calls, pnsg_ready, pnsg_closed, pnsg_fault;
#define R ((volatile int32_t*)0x13810000)
#define LIVE ((struct pnl_live_context*)0x13810100)
#define SECTOR ((uint8_t*)0x13811000)

void pn_stage_note(uint32_t stage, uint32_t tag, uint32_t detail) {
    (void)stage;
    (void)detail;
    R[10] = (int32_t)tag;
}

void pn_stage_failure(uint32_t error, uint32_t reason, uint32_t detail) {
    R[11] = (int32_t)error;
    R[12] = (int32_t)reason;
    R[13] = (int32_t)detail;
}

void __attribute__((section(".entry"))) start(void) {
    R[0] = 1;
    /* Keep a real stock REL descriptor open while attempting the transfer.
     * It must prevent detach and still be usable before a retry. */
    char path[128];
    uint8_t* stock = SECTOR + PNST_SECTOR_BYTES;
    if (!pn_cx_disk_paths(path, 0, SELECTED_LAUNCHER, SELECTED_NAME))
        return;
    int32_t fd = pn_stock31_open_readonly(0, path);
    if (fd < 0)
        return;
    R[14] = pnl_cx_take_storage(LIVE, (uint8_t*)PACKED, pn_cx_layout.bytes, &pn_cx_layout,
                                SELECTED_LAUNCHER, SELECTED_NAME, SECTOR);
    if (R[14] != PNL_LIVE_HANDLES || LIVE->unmount_called || LIVE->log_paused || pnsg_calls ||
        pnsg_config.sectors)
        return;
    if (pn_stock31_seek(fd, PNST_DATA_OFFSET, 0) != PNST_DATA_OFFSET ||
        pn_stock31_read(fd, stock, PNST_SECTOR_BYTES) != PNST_SECTOR_BYTES || pn_stock31_close(fd))
        return;
    R[1] = pnl_cx_take_storage(LIVE, (uint8_t*)PACKED, pn_cx_layout.bytes, &pn_cx_layout,
                               SELECTED_LAUNCHER, SELECTED_NAME, SECTOR);
    if (R[1])
        return;
    R[0] = 2;
    R[2] = (int32_t)pnsg_config.sectors;
    R[3] = pnsi_resident_transfer(0, 1, 0, SECTOR, 1);
    R[4] = pnsi_resident_transfer(0, 3, 0, 0, 0);
    R[5] = pnsg_shutdown();
    R[6] = (int32_t)pnsg_calls;
    R[7] = (int32_t)pnsg_ready;
    R[8] = (int32_t)pnsg_closed;
    R[9] = (int32_t)pnsg_fault;
    for (unsigned i = 0; i < PNST_SECTOR_BYTES; ++i)
        if (stock[i] != SECTOR[i])
            return;
    R[15] = pnl_cx_take_storage(LIVE, (uint8_t*)PACKED, pn_cx_layout.bytes, &pn_cx_layout,
                                SELECTED_LAUNCHER, SELECTED_NAME, SECTOR);
    R[0] = 100;
}
