/* SPDX-License-Identifier: MIT
 * First-generation CX backend for the common launcher. Only the selected
 * image is expanded, directly into the aligned transition buffer.
 */
#include "cx_capture_power.h"
#include "disk_family.h"
#include "pn_block.h"
#include "pn_cx_nest.h"
#include "pn_unified.h"
#include <string.h>
extern void* open_file(const char*, const char*);
extern unsigned read_file(void*, unsigned, unsigned, void*);
extern int seek_file(void*, long, int), close_file(void*);
extern long tell_file(void*);
#include "cx_disk_link.h"
#include "cx_guest_adc.h"
#include "cx_stage.h"
#include "pn_compressed.h"
#include "pn_cx_flat.h"
#include "pn_cx_record.h"
#include "pn_cx_storage.h"
#include "transfer.h"
#include <stdint.h>

extern void* stage_alloc(unsigned);
extern void stage_free(void*);
extern unsigned hwtype(void), subtype(void), available(unsigned), interrupts(unsigned);
extern void dialog(unsigned, const void*, const void*, const char**);
extern const uint8_t _start[] __attribute__((visibility("hidden")));
extern const uint8_t __image_end[] __attribute__((visibility("hidden")));
extern const uint8_t pn_sram_blob[] __attribute__((visibility("hidden")));

enum { SCRATCH = 10240 };
_Static_assert(PN_TRANSITION_STACK_BYTES + PN_BOOT_CONTEXT_BYTES <= SCRATCH, "transition buffer");
_Static_assert(sizeof(struct cx_panel) == 32, "panel ABI");
_Static_assert(CX_ADC + sizeof(struct cx_adc_input) <= CX_RESIDENT, "ADC ABI");
_Static_assert(CX_PANEL + sizeof(struct cx_panel) <= CX_LENGTH, "panel location");

static int report(int rc, const char* text) {
    const char* opts[] = {"DLG", 0};
    uint16_t msg[128];
    unsigned n = 0;
    while (*text && n < 110)
        msg[n++] = (uint8_t)*text++;
    msg[n++] = ' ';
    msg[n++] = '(';
    unsigned v = (unsigned)(rc < 0 ? -rc : rc);
    for (unsigned nibbles = 4; nibbles > 0; nibbles--)
        msg[n++] = (uint8_t)"0123456789ABCDEF"[(v >> (4 * (nibbles - 1))) & 15u];
    msg[n++] = ')';
    msg[n] = 0;
    unsigned old = interrupts(0);
    dialog(0, u"phoeNirvana   /   CX", msg, opts);
    interrupts(old);
    return rc;
}

/* Ndless stdio accepts /documents/..., whereas stock REL requires A:\.... */
static int native_path(char out[128], const char* argv0) {
    if (argv0[0] == 'A' && argv0[1] == ':')
        argv0 += 2;
    if (*argv0 != '/' && *argv0 != '\\')
        return 0;
    out[0] = 'A';
    out[1] = ':';
    for (unsigned n = 2; n < 128; n++) {
        char v = *argv0++;
        out[n] = v == '/' ? '\\' : v;
        if (!v)
            return 1;
    }
    return 0;
}

static int in_stock_ram(const void* start, unsigned n) {
    uint32_t a = (uint32_t)(uintptr_t)start;
    return !(a & 3) && a >= CX_RAM && n && n <= IDENTITY_END - CX_RAM && a <= IDENTITY_END - n;
}

static int handoff(struct cx_stage* image, uint8_t* work, const char* launcher, uint32_t* nand_id,
                   struct pn_disk_progress* ui, struct pnnest_handoff* roots) {
    struct pnl_live_context live;
    uint8_t* base = image->data;
    struct pn_compressed_handoff h = {
        (uint32_t)base, image->size, (uint32_t)pn_sram_blob,
        SRAM_BYTES,     1,           (uint32_t)work + PN_TRANSITION_STACK_BYTES};
    if (!cx_input(h.source, h.source_bytes) || !in_stock_ram(work, SCRATCH) ||
        !in_stock_ram(_start, (uint32_t)(__image_end - _start)) ||
        !in_stock_ram(pn_sram_blob, SRAM_BYTES) || pn_cx_layout.bytes > 0x16c0000u - CX_RESIDENT)
        return -50;

    uint32_t* disk = (uint32_t*)(base + DISK_COUNT_AT);
    uint32_t* gate = (uint32_t*)(base + GATE_COUNT_AT);
    if (*disk != GATE_SECTORS || *gate != GATE_SECTORS)
        return -53;
    (void)cx_capture_power((void*)(base + CX_POWER_ID_OFFSET), work);
    if (pnnest_cx_queues(roots, ui->disk_name) || pnnest_cx_capture(base, roots))
        return -59;
    (void)pn_disk_remember(ui);
    if (pn_cx_record((uint8_t*)h.boot_context, base))
        return -52;
    uint32_t sectors = 0;
    int rc = pnl_cx_detach(&live, base + CX_RESIDENT, pn_cx_layout.bytes, &pn_cx_layout, launcher,
                           ui->disk_name, work, &sectors);
    if (rc)
        return rc;
    /* Interrupts are masked. Snapshot calibration and brightness on this unit
     * only, immediately before the peripheral owner changes. */
    uint32_t fb = *(volatile const uint32_t*)0xc0000010u;
    struct cx_power power;
    /* The selected PNST header has been validated and bound into the
     * resident by pnl_cx_detach. Update both inactive guest views. */
    *disk = sectors;
    *gate = sectors;
    if (fb < 0x11801000u || fb > CX_TOP - 320u * 240u * 2u ||
        (fb < h.source + h.source_bytes && fb + 320u * 240u * 2u > h.source))
        rc = -54;
    else if (!(cx_read_stock(PNL_STOCK_SELECTION, &power, 0) & CX_STOCK_POWER) ||
             cx_capture_adc((struct cx_adc_input*)(base + CX_ADC)))
        rc = -55;
    else if (power.battery.low_flag)
        rc = -56;
    else if (cx_capture_backlight((struct cx_panel*)(base + CX_PANEL)))
        rc = -57;
    else {
        struct pn_quiesce_diagnostic* diagnostic = (void*)work;
        int reason = pn_compressed_enter(&h, diagnostic);
        rc = reason ? -100 - (int)diagnostic->reason : -58;
        if (diagnostic->reason == PN_QREASON_NAND_ID && (diagnostic->valid_mask & PN_QDIAG_NAND_ID))
            *nand_id = diagnostic->nand_id;
    }
    /* Only reversible failures return from pn_compressed_enter. No SWI
     * (including free or a dialog) until the stock owner is restored. */
    pnl_live_restore(&live);
    return rc;
}

static const char* failure(int rc) {
    switch (rc) {
    case CX_STAGE_OPEN:
        return "Put payload.pncz.tns next to launcher.tns.";
    case CX_STAGE_ALLOC:
        return "No free 23 MiB block. Save, restart and try again.";
    case CX_STAGE_LENGTH:
    case CX_STAGE_READ:
    case -51:
        return "Replace payload.pncz.tns with the copy supplied with this "
               "launcher.";
    case CX_STAGE_MAPPING:
    case -50:
        return "Cannot reserve launch memory. Save and restart.";
    case -53:
        return "Guest storage adapter does not match this launcher.";
    case -56:
        return "Stock OS reports a low battery. Charge before retrying.";
    case -100 - PN_QREASON_ADC_ACTIVE:
    case -100 - PN_QREASON_ADC_GATES:
    case -100 - PN_QREASON_ADC_CHANNEL:
        return "Battery measurement busy. Wait a moment and try again.";
    case -100 - PN_QREASON_USB_CLOCK:
        return "USB controller busy. Disconnect USB and retry.";
    case -100 - PN_QREASON_LCD_PREFLIGHT:
        return "Cannot keep the stock display active. Report this code.";
    case PNL_CX_DISK:
        return "Check the selected disk next to launcher.tns.";
    case -59:
        return "Cannot open Nest for this disk. Check its folder and free space.";
    case PNL_LIVE_HANDLES:
    case PNL_LIVE_LOCK:
    case PNL_LIVE_LOGGER:
        return "Storage busy. Close documents and finish USB transfers.";
    default:
        return "Launch stopped. Report this code.";
    }
}

/* Report the four READID bytes only after remount and release. This is
 * the flash part ID, not a unit serial or an additional NAND transaction. */
int pn_cx_status(int rc, uint32_t nand_id) {
    if (rc == -100 - PN_QREASON_NAND_ID) {
        char message[] = "Unsupported NAND ID 00000000. Report this code.";
        unsigned start = sizeof("Unsupported NAND ID ") - 1;
        for (unsigned i = 0; i < 8; i++)
            message[start + i] = "0123456789ABCDEF"[(nand_id >> (28 - 4 * i)) & 15u];
        return report(rc, message);
    }
    return report(rc, failure(rc));
}

int pn_cx_host(uint32_t signature) {
    if (signature != PNL_STOCK_SELECTION)
        return 0;
    if (!available(14) || !available(30))
        return -1;
    uint32_t mode;
    __asm__ volatile("mrs %0,cpsr" : "=r"(mode));
    if ((mode & 0x3fu) != 0x13u || !hwtype() || subtype() != 0 ||
        (*(volatile const uint32_t*)0x900a0000u & 0xffffffu) != 0x101u)
        return report(-40, "Use a supported first-generation CX non-CAS host.");
    static const uint8_t ids[] = {0, 1, 2, 3, 5, 6, 15, 16, 19, 20, 33, 61, 74, 89};
    for (unsigned i = 0; i < sizeof ids; i++)
        if (!available(ids[i]))
            return report(-41, "Missing Ndless file or memory service.");
    return 1;
}
int pn_cx_roots(const char* argv0, char path[128], struct pnnest_handoff* roots) {
    if (argv0[0] == '/' && argv0[1] == '/')
        argv0++;
    if (!native_path(path, argv0))
        return -42;
    return pnnest_cx_setup(roots, path, "A:\\documents");
}
enum { BLOCK = 65536, LIMIT = BLOCK + BLOCK / 255 + 16 };
static int expand(struct cx_stage* image, struct pn_disk_progress* ui, void* file, uint8_t* buf) {
    if (seek_file(file, 0, 2))
        return CX_STAGE_LENGTH;
    long bytes = tell_file(file);
    if ((bytes != PN_SETUP_BYTES && bytes != PN_BASE_BYTES) || seek_file(file, PN_CM_BYTES, 0))
        return CX_STAGE_LENGTH;
    uint32_t header[2];
    if (read_file(header, 1, 8, file) != 8 || header[0] != 0x344c4e50 || header[1] != CX_LENGTH)
        return CX_STAGE_LENGTH;
    int rc = cx_stage_reserve(image, CX_LENGTH);
    if (rc)
        return rc;
    pn_image_begin(ui, image->data, image->size);
    uint32_t remain = PN_CX_BYTES - 8, crc = 0;
    for (unsigned done = 0; done < CX_LENGTH; done += BLOCK) {
        if (!ui->force_menu && (*(volatile uint16_t*)0x900e0014u & 256))
            return PN_BACK_TO_MENU;
        uint32_t n;
        if (remain < 4 || read_file(&n, 1, 4, file) != 4 || !n || n > LIMIT || n > remain - 4 ||
            read_file(buf, 1, n, file) != n || !pn_block_decode(image->data + done, BLOCK, buf, n))
            return CX_STAGE_READ;
        crc = pncp_crc32_extend(crc, image->data + done, BLOCK);
        remain -= 4 + n;
        pn_image_progress(ui, done + BLOCK, CX_LENGTH);
    }
    return !remain && crc == PAYLOAD_CRC ? 0 : -51;
}
int pn_cx_launch(const char* path, struct pn_disk_progress* ui, uint8_t* work,
                 struct pnnest_handoff* roots, uint32_t* nand_id) {
    struct cx_stage image = {0};
    uint32_t mask = pnl_live_interrupts(0);
    void* file = open_file(ui->payload, "rb");
    int rc = CX_STAGE_OPEN;
    if (file) {
        uint8_t* block = stage_alloc(LIMIT);
        rc = block ? expand(&image, ui, file, block) : CX_STAGE_ALLOC;
        if (block)
            stage_free(block);
        if (close_file(file) && rc >= 0)
            rc = CX_STAGE_CLOSE;
        if (!rc)
            rc = handoff(&image, work, path, nand_id, ui, roots);
        cx_stage_release(&image);
    }
    pnl_live_interrupts(mask);
    return rc;
}
