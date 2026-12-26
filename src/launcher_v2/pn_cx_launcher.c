/* SPDX-License-Identifier: MIT
 * Ordinary Zehn entry. The only files read are two siblings of argv[0].
 * The stock GUI retains the volume until all files are closed.
 */
#include <stdint.h>
#include "cx_disk_link.h"
#include "cx_guest_adc.h"
#include "cx_stage.h"
#include "pn_compressed.h"
#include "pn_cx_flat.h"
#include "pn_cx_record.h"
#include "pn_cx_storage.h"
#include "transfer.h"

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

static int handoff(struct cx_stage* image, uint8_t* work, const char* launcher, uint32_t* nand_id) {
    struct pnl_live_context live;
    uint8_t* base = image->data;
    struct pn_compressed_handoff h = {
        (uint32_t)base, image->size, (uint32_t)pn_sram_blob,
        SRAM_BYTES,     1,           (uint32_t)work + PN_TRANSITION_STACK_BYTES};
    if (!cx_input(h.source, h.source_bytes) || !in_stock_ram(work, SCRATCH) ||
        !in_stock_ram(_start, (uint32_t)(__image_end - _start)) ||
        !in_stock_ram(pn_sram_blob, SRAM_BYTES) || pn_cx_layout.bytes > 0x16c0000u - CX_RESIDENT)
        return -50;
    if (pncp_crc32(base, image->size) != PAYLOAD_CRC)
        return -51;
    uint32_t* disk = (uint32_t*)(base + DISK_COUNT_AT);
    uint32_t* gate = (uint32_t*)(base + GATE_COUNT_AT);
    if (*disk != GATE_SECTORS || *gate != GATE_SECTORS)
        return -53;
    if (pn_cx_record((uint8_t*)h.boot_context, base))
        return -52;
    uint32_t sectors = 0;
    int rc = pnl_cx_detach(&live, base + CX_RESIDENT, pn_cx_layout.bytes, &pn_cx_layout, launcher,
                           VOLUME_NAME, work, &sectors);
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
        return "Put guest.tns next to launcher.tns.";
    case CX_STAGE_ALLOC:
        return "No free 23 MiB block. Save, restart and try again.";
    case CX_STAGE_LENGTH:
    case CX_STAGE_READ:
    case -51:
        return "Replace guest.tns with the copy supplied with this launcher.";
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
        return "Check " VOLUME_NAME " next to launcher.tns.";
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
static __attribute__((noinline)) int finish(int rc, uint32_t nand_id) {
    if (rc == -100 - PN_QREASON_NAND_ID) {
        char message[] = "Unsupported NAND ID 00000000. Report this code.";
        unsigned start = sizeof("Unsupported NAND ID ") - 1;
        for (unsigned i = 0; i < 8; i++)
            message[start + i] = "0123456789ABCDEF"[(nand_id >> (28 - 4 * i)) & 15u];
        return report(rc, message);
    }
    return report(rc, failure(rc));
}

int pn_main(int argc, char** argv) {
    if (argc < 1 || !argv || !argv[0] || !available(14) || !available(30))
        return 1;
    uint32_t mode;
    __asm__ volatile("mrs %0,cpsr" : "=r"(mode));
    if ((mode & 0x3fu) != 0x13u || !hwtype() || subtype() != 0 ||
        *(volatile const uint32_t*)0x10000020u != PNL_STOCK_SELECTION ||
        (*(volatile const uint32_t*)0x900a0000u & 0xffffffu) != 0x101u)
        return report(-40, "Use the matching first-generation CX non-CAS host.");
    static const uint8_t ids[] = {0, 1, 3, 5, 6, 33, 89};
    for (unsigned i = 0; i < sizeof ids; i++)
        if (!available(ids[i]))
            return report(-41, "Missing Ndless file or memory service.");
    char path[128];
    if (!native_path(path, argv[0]))
        return report(-42, "Move the files to a shorter folder name.");
    uint32_t mask = pnl_live_interrupts(0);
    struct cx_stage image = {0};
    uint32_t nand_id = 0;
    int rc = cx_stage_load(&image, argv[0], "guest.tns", CX_LENGTH);
    if (!rc) {
        uint8_t* work = stage_alloc(SCRATCH);
        rc = work ? handoff(&image, work, path, &nand_id) : CX_STAGE_ALLOC;
        if (work)
            stage_free(work);
        cx_stage_release(&image);
    }
    pnl_live_interrupts(mask);
    return finish(rc, nand_id);
}
