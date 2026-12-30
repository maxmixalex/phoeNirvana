/* SPDX-License-Identifier: MIT
 * Stage compressed input and any optional record resource in the same scatter list.
 */
#include "boot_package.h"
#include "cx_capture_power.h"
#include "cx_disk_link.h"
#include "cx_guest_adc.h"
#include "cx_stage.h"
#include "disk_family.h"
#include "disk_setup.h"
#include "pn_compressed.h"
#include "pn_cx_flat.h"
#ifdef PN_UNIFIED
#include "pn_cx_host.h"
#endif
#include "pn_cx_nest.h"
#include "pn_cx_record.h"
#include "pn_cx_storage.h"
#include "pn_launcher_animation.h"
#include "pn_legacy_lcd_context.h"
#include "pn_unified.h"
#include "transfer.h"
#include <stdint.h>
#include <string.h>

extern unsigned hwtype(void), subtype(void), available(unsigned), interrupts(unsigned);
extern void dialog(unsigned, const void*, const void*, const char**);
extern const uint8_t _start[] __attribute__((visibility("hidden")));
extern const uint8_t __image_end[] __attribute__((visibility("hidden")));
extern const uint8_t pn_sram_blob[] __attribute__((visibility("hidden")));

#ifdef PN_WARM
#include "warm_seed.h"
#define CX_EXTRA PW_BYTES
#else
#define CX_EXTRA 0
#endif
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

/* Keep the normal contiguous fast path. With a fragmented stock heap the
 * same reader fills page-aligned pieces directly, including split streams. */
static int reserve(struct cx_transfer* t, unsigned bytes) {
    int rc = cx_stage_reserve(&t->part[0], bytes);
    if (!rc) {
        t->count = 1;
        return 0;
    }
    if (rc != CX_STAGE_ALLOC && rc != CX_STAGE_MAPPING)
        return rc;
    while (bytes) {
        unsigned n = bytes > CX_BLOCK ? CX_BLOCK : bytes;
        rc = cx_stage_reserve(&t->part[t->count], n);
        if (rc)
            return rc;
        t->count++;
        bytes -= n;
    }
    return 0;
}

static uint8_t* segment(void* owner, unsigned offset, unsigned* length) {
    struct cx_transfer* t = owner;
    unsigned i = t->count == 1 ? 0 : offset / CX_BLOCK;
    offset -= i * CX_BLOCK;
    if (i >= t->count || offset >= t->part[i].size)
        return 0;
    unsigned room = t->part[i].size - offset;
    if (*length > room)
        *length = room;
    return t->part[i].data + offset;
}

extern void* pn_fopen(const char*, const char*);
extern int pn_ferror(void*), pn_fclose(void*);

static void release_input(struct cx_transfer* t) {
    while (t->count)
        cx_stage_release(&t->part[--t->count]);
}

#include "record_resource.h"

static int reserve_input(struct cx_transfer* t, unsigned bytes, const char* live) {
    void* file = cx_input(bytes + PNND_RESOURCE_BYTES + CX_EXTRA) ? open_resource(live) : 0;
    if (!file)
        return reserve(t, bytes + CX_EXTRA);
    int rc = reserve(t, bytes + PNND_RESOURCE_BYTES + CX_EXTRA);
    if (rc) {
        pn_fclose(file);
        release_input(t);
        return reserve(t, bytes + CX_EXTRA);
    }
    t->trailing = PNND_RESOURCE_BYTES;
    unsigned pos = 0;
    while (pos < t->trailing) {
        unsigned n = t->trailing - pos;
        uint8_t* dst = segment(t, bytes + pos, &n);
        if (!dst || !n || pn_fread(dst, 1, n, file) != n)
            break;
        pos += n;
    }
    uint8_t extra;
    int exact = pos == t->trailing && !pn_fread(&extra, 1, 1, file) && !pn_ferror(file);
    if (!pn_fclose(file) && exact)
        t->resource = pos;
    return 0;
}

static int active_frame(const struct cx_transfer* t, uint32_t fb) {
    if (fb < CX_RAM || fb > CX_TOP - CX_PIXELS ||
        cx_intersects(fb, CX_PIXELS, (uintptr_t)t, sizeof(*t)))
        return 0;
    for (unsigned i = 0; i < t->count; ++i)
        if (cx_intersects(fb, CX_PIXELS, (uintptr_t)t->part[i].data, t->part[i].size))
            return 0;
    return 1;
}

static int handoff(struct cx_transfer* t, unsigned bytes, uint8_t* work, const char* launcher,
                   uint32_t* detail, struct pn_disk_progress* ui, struct pnnest_handoff* roots) {
    struct pnl_live_context live;
    struct pn_compressed_handoff h = {
        (uint32_t)t, bytes, (uint32_t)pn_sram_blob,
        SRAM_BYTES,  1,     (uint32_t)work + PN_TRANSITION_STACK_BYTES};
    if (!in_stock_ram(work, SCRATCH) || !in_stock_ram(_start, (uint32_t)(__image_end - _start)) ||
        !in_stock_ram(pn_sram_blob, SRAM_BYTES) || pn_cx_layout.bytes > 0x16c0000u - CX_RESIDENT)
        return -50;

    struct cx_bindings* b = &t->bindings;
    /* pnla_state is the first member of the common launcher display owner. */
    struct pnla_state* animation = ui->owner;
    pnla_progress(animation, PNLA_CONTAINER, 0, 0);
    b->board_revision = 0;
    if (cx_capture_power(&b->platform, work)) {
        /* Both copies of the manufacturing page already agree. Zero is a
         * real revision, so distinguish it from a missing handoff. */
        uint32_t revision = work[0x806] | ((uint32_t)work[0x807] << 8);
        b->board_revision = revision | (~revision << 16);
    }
    if (pnnest_cx_queues(roots, ui->disk_name) || pnnest_cx_capture(&b->nest, b->authority, roots))
        return -59;
    (void)pn_disk_remember(ui);
    pnla_progress(animation, PNLA_MEMORY, 0, 0);
    if (pn_cx_record_slots((uint8_t*)h.boot_context, b->records))
        return -52;
    /* Reuse the disk binder against a 152-byte projection of the two
     * resident slots. The SRAM side checks the real template after decode. */
    struct pn_cx_binding compact = pn_cx_layout;
    compact.bytes = sizeof(b->identity) + sizeof(b->path);
    compact.identity = 0;
    compact.path = sizeof(b->identity);
    memcpy(b->identity, compact.initial, sizeof(b->identity));
    int rc = pnl_cx_detach(&live, (void*)b, compact.bytes, &compact, launcher, ui->disk_name, work,
                           &b->sectors);
    if (rc == PNL_LIVE_STACK)
        *detail = live.detail;
    if (rc)
        return rc;
    /* Interrupts are masked. Snapshot calibration and brightness on this unit
     * only, immediately before the peripheral owner changes. */
    pnla_progress(animation, PNLA_DISPLAY, 0, 0);
    uint32_t fb = *(volatile const uint32_t*)0xc0000010u;
    struct cx_power power;
    struct pn_legacy_lcd_boot* lcd = (void*)(h.boot_context + PN_LCD_BOOT_OFFSET);
    for (unsigned i = 0; i < 4; ++i)
        lcd->timing[i] = ((volatile uint32_t*)0xc0000000u)[i];
    lcd->control = *(volatile uint32_t*)0xc0000018u;
    lcd->valid = PN_LCD_BOOT_VALID_CLCD;
    if (!active_frame(t, fb))
        rc = -54;
    else if (cx_capture_adc(&b->adc, &power))
        rc = -55;
    else if (power.battery.low_flag)
        rc = -56;
    else if (cx_capture_backlight(&b->panel))
        rc = -57;
    else {
        struct pn_quiesce_diagnostic* diagnostic = (void*)work;
        pnla_progress(animation, PNLA_HANDOFF, 1, 1);
        int reason = pn_compressed_enter(&h, diagnostic);
        rc = reason ? -100 - (int)diagnostic->reason : -58;
        if (diagnostic->reason == PN_QREASON_NAND_ID && (diagnostic->valid_mask & PN_QDIAG_NAND_ID))
            *detail = diagnostic->nand_id;
    }
    /* Only reversible failures return from pn_compressed_enter. No SWI
     * (including free or a dialog) until the stock owner is restored. */
    pnl_live_restore(&live);
    return rc;
}

static const char* failure(int rc) {
    switch (rc) {
    case CX_STAGE_OPEN:
        return "Cannot open the selected OS or Runtime.";
    case CX_STAGE_ALLOC:
        return "Not enough free memory for compressed input.";
    case CX_STAGE_LENGTH:
    case CX_STAGE_READ:
    case -51:
        return "Check the selected OS and Runtime files.";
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
        return "Cannot read the selected virtual disk.";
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

static int report_detail(int rc, char* hex, char* message, uint32_t detail) {
    for (unsigned i = 0; i < 8; i++)
        hex[i] = "0123456789ABCDEF"[(detail >> (28 - 4 * i)) & 15u];
    return report(rc, message);
}

int pn_cx_status(int rc, uint32_t detail) {
    if (rc == PNL_LIVE_STACK) {
        char message[] = "Cannot use the current task stack at 00000000. Report this code.";
        return report_detail(rc, message + sizeof("Cannot use the current task stack at ") - 1,
                             message, detail);
    }
    if (rc == -100 - PN_QREASON_NAND_ID) {
        /* Reuse the captured flash part ID after remount and release. */
        char message[] = "Unsupported NAND ID 00000000. Report this code.";
        return report_detail(rc, message + sizeof("Unsupported NAND ID ") - 1, message, detail);
    }
    return report(rc, failure(rc));
}

static int pn_cx_stock_signature(uint32_t signature) {
#ifdef PN_UNIFIED
    return pn_cx_lookup(signature) != 0;
#else
    return signature == PNL_STOCK_SELECTION || signature == 0x103b1e60u;
#endif
}
int pn_cx_host(uint32_t signature) {
    if (!pn_cx_stock_signature(signature))
        return 0;
    if (!available(14) || !available(30))
        return -1;
    uint32_t mode;
    __asm__ volatile("mrs %0,cpsr" : "=r"(mode));
    if ((mode & 0x3fu) != 0x13u || !hwtype() ||
        (*(volatile const uint32_t*)0x900a0000u & 0xffffffu) != 0x101u)
        return report(-40, "Use a supported first-generation CX host.");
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
int pn_cx_launch(const char* path, struct pn_disk_progress* ui, uint8_t* work,
                 struct pnnest_handoff* roots, uint32_t* detail) {
    struct cx_stage descriptor = {0};
    /* Keep the Ndless entry mask during ordinary file I/O, as in the menu.
     * Unmasking here lets the stock busy screen overwrite our live frame.
     * pnl_live_begin opens its own IRQ windows for logger close and unmount. */
    unsigned bytes = pn_boot_length(ui);
    int rc = CX_STAGE_LENGTH;
    if (cx_input(bytes + CX_EXTRA))
        rc = cx_stage_reserve(&descriptor, sizeof(struct cx_transfer));
    if (!rc) {
        struct cx_transfer* t = (void*)descriptor.data;
        memset(t, 0, sizeof(*t));
        t->os_id = ui->os_id;
        rc = reserve_input(t, bytes, ui->live);
        if (!rc) {
#ifdef PN_WARM
            extern void* pn_malloc(uint32_t);
            extern void pn_free(void*);
            uint8_t* tail = pn_malloc(PW_BYTES);
            if (!tail || !pw_seed(tail, ui, pn_sram_blob, SRAM_BYTES))
                rc = CX_STAGE_ALLOC;
            for (unsigned i = 0; !rc && i < PW_BYTES;) {
                unsigned n = PW_BYTES - i;
                uint8_t* dest = segment(t, bytes + t->trailing + i, &n);
                if (!dest || !n) {
                    rc = CX_STAGE_LENGTH;
                    break;
                }
                memcpy(dest, tail + i, n);
                i += n;
            }
            if (tail)
                pn_free(tail);
        }
        if (!rc) {
#endif
            pn_image_begin(ui, t->part[0].data, t->part[0].size);
            rc = pn_read_boot_scatter(ui, t, segment, bytes);
            if (!rc)
                pnla_progress(ui->owner, PNLA_PAYLOAD_HASH, bytes, bytes);
            if (!rc)
                rc = handoff(t, bytes, work, path, detail, ui, roots);
        }
        release_input(t);
        cx_stage_release(&descriptor);
    }
    return rc;
}
