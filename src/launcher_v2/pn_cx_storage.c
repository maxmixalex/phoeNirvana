/* SPDX-License-Identifier: MIT */
#include "pn_cx_storage.h"
#ifdef PN_UNIFIED
#include "pn_cx_host.h"
#endif
#include "gateway.h"
#include "pnsc_transaction.h"
#include "../stock_container/pn_sparse.h"
#include "resident_stock31_platform.h"
#include "stock31_selected.h"

#ifndef PNL_CX_EXACT_ABI
#error Requires a selected stock CX live ABI
#endif
#if PNL_STOCK_SELECTION != PNR_STOCK31_SELECTION
#error Stock VFS and resident must use matching driver profiles
#endif

extern volatile uint32_t pnsg_ready, pnsg_closed, pnsg_busy, pnsg_fault;
extern int pnsi_resident_transfer(void*, uint32_t, uint32_t, void*, uint32_t);

struct selection {
    struct pnst_identity identity;
    uint32_t protocol, reserved;
};
_Static_assert(sizeof(struct selection) == 32, "PNST launcher identity");

static int inspect(const char* launcher, const char* name, uint8_t* scratch,
                   struct selection* disk) {
    char path[128];
    if (!pn_cx_disk_paths(path, 0, launcher, name))
        return 0;
    int32_t fd = pn_stock31_open_readonly(0, path);
    if (fd < 0)
        return 0;
    int32_t got = pn_stock31_read(fd, scratch, PNST_SECTOR_BYTES);
    int32_t size = pn_stock31_seek(fd, 0, 2);
    if (pn_stock31_close(fd) || got != PNST_SECTOR_BYTES || size < 0)
        return 0;
    if (sp_header(scratch)) {
        unsigned sectors = sp_word(scratch + 20);
        if (!sectors || sectors > 40960 || sectors % 8192 || size < SP_DATA ||
            (unsigned)size > SP_DATA + (sectors / 32 + 1) * SP_BLOCK)
            return 0;
        sp_mark(scratch, 0);
        size = (int)((sectors + 11) * SP_SECTOR);
    }
    disk->protocol = 1;
    disk->reserved = 0;
    return pnst_validate_header(scratch, PNST_SECTOR_BYTES, (uint32_t)size, 0, 0,
                                &disk->identity) == PNST_OK;
}

static int media_ready(void) {
    uint32_t interface = PNR31_NTM_INTERFACE, sample = PNR31_NAND_SAMPLE;
#ifdef PN_UNIFIED
    const struct pn_cx_host_info* host = pn_cx_lookup(*(const volatile uint32_t*)0x10000020u);
    if (!host)
        return 0;
    interface = host->ntm;
    sample = host->sample;
#endif
    const uint32_t* bus = (const uint32_t*)interface;
    if (bus[0] != PNR31_CONTROLLER || bus[1] != PNR31_APERTURE || (bus[2] & 65535u) != 1 ||
        !PNR31_CONTROLLER_ACTIVE(*(volatile const uint32_t*)PNR31_CONTROLLER))
        return 0;
    /* Same single status sample used at a normal resident flush. No
     * interrupt-dependent wait after the stock task has stopped. */
    uint32_t status = 0;
    ((void (*)(const void*, uint32_t*))sample)(bus, &status);
    return (status & 0xc1u) == 0x40u;
}

int32_t pnl_cx_detach(struct pnl_live_context* live, uint8_t* pages, uint32_t bytes,
                      const struct pn_cx_binding* layout, const char* launcher, const char* name,
                      uint8_t scratch[2048], uint32_t* sectors) {
    struct selection disk;
    if (!live || !scratch || !pages || !layout || !sectors)
        return PNL_LIVE_ARGUMENT;
    if (!inspect(launcher, name, scratch, &disk))
        return PNL_CX_DISK;
    int32_t rc = pnl_live_begin(live);
    if (rc)
        return rc;
    /* Keep a failed busy-volume attempt retryable. Binding consumes the
     * pristine template and must not happen until the stock volume is gone. */
    if (pn_cx_bind_named_disk(pages, bytes, layout, (const uint8_t*)&disk, launcher, name)) {
        pnl_live_restore(live);
        return PNL_CX_DISK;
    }
    if (!media_ready())
        pnl_live_uncertain(live, PNL_CX_MEDIA, 0);
    *sectors = disk.identity.sectors;
    return 0;
}

int32_t pnl_cx_take_storage(struct pnl_live_context* live, uint8_t* pages, uint32_t bytes,
                            const struct pn_cx_binding* layout, const char* launcher,
                            const char* name, uint8_t scratch[2048]) {
    if (pnsg_ready || pnsg_busy || pnsg_fault || pnsg_closed || pnsg_config.magic != PNSG_MAGIC)
        return PNL_CX_BUSY;
    uint32_t count;
    int32_t rc = pnl_cx_detach(live, pages, bytes, layout, launcher, name, scratch, &count);
    if (rc)
        return rc;
    pnsg_config.sectors = count;
    /* A second FlashFX owner can change the NAND mapping even on mount.
     * Invalidate rollback before the first resident call, not after it. */
    live->stage = PNL_CX_OWNED;
    rc = pnsi_resident_transfer(0, 4, 0, 0, 0);
    if (rc || !pnsg_ready)
        pnl_live_uncertain(live, PNL_CX_MEDIA, (uint32_t)rc);
    return 0;
}
