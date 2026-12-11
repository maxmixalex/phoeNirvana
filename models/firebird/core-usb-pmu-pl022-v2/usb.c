#include <stdint.h>
void pn_usb_packet(int, int, const void *, uint32_t);
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "emu.h"
#include "usb.h"
#include "usblink.h"
#include "interrupt.h"
#include "mem.h"
#include "misc.h"

extern void usblink_receive(int ep, uint8_t *buf, uint32_t size);
extern void usblink_complete_send(int ep);

usb_state usb;

/* Called before reading or mutating USB state. The harness stops nonlocally,
 * before an unavailable read could be consumed as a successful idle value. */
void pn_usb_pmu_fault(uint32_t, uint32_t, uint32_t, int, uint32_t);
void pn_usb_pmu_unmodeled_mode_read(uint32_t, uint32_t);
static bool pn_usb_pmu_allow(uint32_t address, uint32_t value,
                             uint32_t width, int writing) {
    uint32_t missing = pn_usb_pmu_missing((address >> 26) & 1u);
    if (!missing) return true;
    /* Explicit exception, not a modeled always-on hardware domain. */
    if (!writing && width == 4 &&
        (address == 0xb00001a8u || address == 0xb40001a8u)) {
        pn_usb_pmu_unmodeled_mode_read(address, missing);
        return true;
    }
    pn_usb_pmu_fault(address, value, width, writing, missing);
    return false; /* Defensive for host fixtures; production callback never returns. */
}


/* phoeNirvana opt-in USBMODE state profile; original usb_state stays 40 bytes. */
static uint32_t pn_usb_modes[2];
static uint32_t pn_usb_modes_known;
static unsigned pn_usb_controller(uint32_t address) { return (address >> 26) & 1u; }
uint32_t pn_usbmode_value(unsigned controller) {
    return controller < 2 ? pn_usb_modes[controller] : 0;
}
uint32_t pn_usbmode_known_mask(void) { return pn_usb_modes_known; }
bool pn_usbmode_suspend(emu_snapshot *snapshot) {
    const uint32_t words[8] = {0x4d554e50u, 1, 32, pn_usb_modes[0],
        pn_usb_modes[1], pn_usb_modes_known, 0, 0};
    return snapshot_write(snapshot, words, sizeof words);
}
bool pn_usbmode_resume(const emu_snapshot *snapshot) {
    if (snapshot->header.version == SNAPSHOT_VER) {
        /* memory_resume calls memory_reset; those reset defaults do not prove
         * the mode at the time an older snapshot was captured. */
        pn_usb_modes[0] = pn_usb_modes[1] = pn_usb_modes_known = 0;
        return true;
    }
    uint32_t words[8];
    if ((snapshot->header.version != PN_USBMODE_SNAPSHOT_VER &&
         snapshot->header.version != 0x504e0001u &&
         snapshot->header.version != 0x504e0002u &&
         snapshot->header.version != 0x504e0003u &&
         snapshot->header.version != 0x504e0004u) ||
        !snapshot_read(snapshot, words, sizeof words) ||
        words[0] != 0x4d554e50u || words[1] != 1 || words[2] != 32 ||
        (words[5] & ~3u) || words[6] || words[7] ||
        (!(words[5] & 1) && words[3]) || (!(words[5] & 2) && words[4]))
        return false;
    pn_usb_modes[0] = words[3];
    pn_usb_modes[1] = words[4];
    pn_usb_modes_known = words[5];
    return true;
}


struct usb_qh { // Queue head
    uint32_t flags;
    uint32_t current_td;
    struct usb_td { // Transfer descriptor
        uint32_t next_td;
        uint32_t flags;
        uint32_t bufptr[5];
    } overlay;
    uint32_t reserved;
    struct usb_setup setup;
};

static void usb_int_check() {
    int_set(INT_USB, (usb.usbsts & usb.usbintr) | ((usb.otgsc >> 24) & (usb.otgsc >> 16)));
}

static void pn_usb_reset_shared(void) {
    memset(&usb, 0, sizeof usb);
    usb.usbcmd = 0x80000;
    usb.portsc = 0xEC000004;
    usb.otgsc = 0x0F20; // 1120 if nothing plugged in
    usb_int_check();
    usblink_reset();
}

void usb_reset(void) {
    pn_usb_reset_shared();
    pn_usb_modes[0] = pn_usb_modes[1] = 0;
    pn_usb_modes_known = 3;
}

void usb_bus_reset_on() {
    usb.portsc &= ~1;
    usb.portsc |= 0x0C000100;
    usb.deviceaddr = 0;
    usb.usbsts |= 0x40;
    usb.epsr = 0;
    usb_int_check();
}

void usb_bus_reset_off() {
    usb.portsc &= ~0x0C000100;
    usb.portsc |= 1;
    usb.usbsts |= 4;
    usb_int_check();
}

static void usb_prime(struct usb_qh *qh, uint32_t epbit) {
    uint32_t tda = qh->overlay.next_td;
    if (tda & 0x1F)
        error("USB: TD not 32-byte aligned");
    struct usb_td *td = (struct usb_td *)(intptr_t)phys_mem_ptr(tda, 0x1C);
    if (!td)
        error("USB: bad TD");

    qh->current_td = tda;
    memcpy(&qh->overlay, td, 0x1C);
    usb.epsr |= epbit;
}

static void usb_complete(struct usb_qh *qh, uint32_t epbit, uint32_t size) {
    uint32_t tda = qh->current_td;
    if (tda & 0x1F)
        error("USB: TD not 32-byte aligned");
    struct usb_td *td = (struct usb_td *)(intptr_t)phys_mem_ptr(tda, 0x1C);
    if (!td)
        error("USB: bad TD");

    td->flags -= size << 16;
    td->flags &= ~0xFF; // clear status bits
    usb.epsr &= ~epbit;
    usb.epcomplete |= epbit;
    if (qh->overlay.flags & 0x8000) { // IOC (interrupt on complete)
        usb.usbsts |= 1;
        usb_int_check();
    }
}

void usb_receive_setup_packet(int endpoint, const void *packet) {
    pn_usb_packet(0, endpoint, packet, 8);
    struct usb_qh *qh = (struct usb_qh *)(intptr_t)phys_mem_ptr(usb.eplistaddr + (endpoint * 0x80), 0x30);
    if (!qh)
        error("USB: bad QH");
    memcpy(&qh->setup, packet, 8);
    //printf("Receive setup packet\n");
    usb.epsetupsr |= 1 << endpoint;
    if (qh->flags & 0x8000) { // IOS (interrupt on setup)
        usb.usbsts |= 1;
        usb_int_check();
    }
}

void usb_receive_packet(int endpoint, const void *packet, uint32_t size) {
    pn_usb_packet(1, endpoint, packet, size);
    if (!(usb.epsr & (1 << endpoint))) {
        printf("USB: can't receive packet, endpoint not primed\n");
        return;
    }
    struct usb_qh *qh = (struct usb_qh *)(intptr_t)phys_mem_ptr(usb.eplistaddr + (endpoint * 0x80), 0x30);
    if (!qh)
        error("USB: bad QH");
    uint32_t maxsize = qh->overlay.flags >> 16 & 0x7FFF;
    //printf("USB: receiving %d, max %d\n", size, maxsize);
    if (size > maxsize) {
        printf("USB: too big\n");
        return;
    }
    if (size) {
        // assumes contiguous buffer
        void *buf = (void *)(intptr_t)phys_mem_ptr(qh->overlay.bufptr[0], size);
        if (!buf)
            error("USB: bad buffer");
        memcpy(buf, packet, size);
    }
    usb_complete(qh, 1 << endpoint, size);
}

/* B0000000 (and B4000000?): USB */
uint8_t usb_read_byte(uint32_t addr) {
    if (!pn_usb_pmu_allow(addr, 0, 1, 0)) return 0;
    //printf("[usb readb %08x]\n", addr);
    if ((addr & 0x1FF) == 0x100) return 0x40; // CAPLENGTH: operational registers start at +40
    return bad_read_byte(addr);
}
uint16_t usb_read_half(uint32_t addr) {
    if (!pn_usb_pmu_allow(addr, 0, 2, 0)) return 0;
    //printf("[usb readh %08x]\n", addr);
    if ((addr & 0x1FF) == 0x102) return 0x0100; // HCIVERSION: EHCI 1.0
    return bad_read_half(addr);
}
uint32_t usb_read_word(uint32_t addr) {
    if (!pn_usb_pmu_allow(addr, 0, 4, 0)) return 0;
    //printf("[usb read  %08x]\n", addr);
    switch (addr & 0x1FF) {
        /* Module identification registers */
        case 0x000: return 0x0042FA05; // ID: revision 0x42, ID 5
        case 0x004: return 0x000002C5; // HWGENERAL
        case 0x008: return 0x10020001; // HWHOST
        case 0x00C: return 0x00000009; // HWDEVICE
        case 0x010: return 0x80050708; // HWTXBUF
        case 0x014: return 0x00000508; // HWRXBUF

            /* Capability registers */
        case 0x100: return 0x01000040; // CAPLENGTH and HCIVERSION
        case 0x104: return 0x00010011; // HCSPARAMS: Port indicator control, port power control, 1 port
        case 0x108: return 0x00000006; // HCCPARAMS: Asynchronous schedule park, programmable frame list
        case 0x10C: return 0x00000000; // HCSP-PORTROUTE

        case 0x120: return 0x00000001; // DCIVERSION: 0.1
        case 0x124: return 0x00000184; // DCCPARAMS: Host capable, device capable, 4 endpoints

            /* Operational registers */
        case 0x140: return usb.usbcmd;
        case 0x144: return usb.usbsts;
        case 0x148: return usb.usbintr;
        case 0x154: return usb.deviceaddr;
        case 0x158: return usb.eplistaddr;
        case 0x184: return usb.portsc;
        case 0x1A4: return usb.otgsc;
        case 0x1A8: if (!emulate_cx) break; return pn_usb_modes[pn_usb_controller(addr)];
        case 0x1AC: return usb.epsetupsr;
        case 0x1B0: return 0; // EPPRIME
        case 0x1B4: return 0; // EPFLUSH
        case 0x1B8: return usb.epsr;
        case 0x1BC: return usb.epcomplete;
        case 0x1C0: return 0x800080; // EPCR0
        case 0x1C4: return 0; // EPCR1
        case 0x1C8: return 0; // EPCR2
        case 0x1CC: return 0; // EPCR3
    }
    return bad_read_word(addr);
}
void usb_write_word(uint32_t addr, uint32_t value) {
    if (!pn_usb_pmu_allow(addr, value, 4, 1)) return;
    //printf("[usb write %08x %08x]\n", addr, value);
    switch (addr & 0x1FF) {
        /* Device/host timer registers */
        case 0x080: return; // used by diags
        case 0x084: return; // used by diags

            /* Operational registers */
        case 0x140: // USBCMD
            if (value & 2) {
                //printf("usb reset\n");
                pn_usb_reset_shared();
                unsigned controller = pn_usb_controller(addr);
                pn_usb_modes[controller] = 0;
                pn_usb_modes_known |= 1u << controller;
                return;
            }
            usb.usbcmd = value;
            return;
        case 0x144: // USBSTS
            usb.usbsts &= ~value;
            usb_int_check();
            return;
        case 0x148: // USBINTR
            usb.usbintr = value & 0x030101D7;
            usb_int_check();
            return;
        case 0x154: // DEVICEADDR
            usb.deviceaddr = value & 0xFE000000;
            return;
        case 0x158: // EPLISTADDR
            usb.eplistaddr = value & 0xFFFFF800;
            return;
        case 0x184: // PORTSC
            return;
        case 0x1A4: // OTGSC
            usb.otgsc = (usb.otgsc & ~0x7F00003B) | (value & 0x7F00003B);
            usb.otgsc &= ~(value & 0x007F0000);
            usb_int_check();
            return;
        case 0x1A8: // USBMODE: retain only actual guest MMIO writes.
            if (emulate_cx) {
                unsigned controller = pn_usb_controller(addr);
                pn_usb_modes[controller] = value;
                pn_usb_modes_known |= 1u << controller;
            }
            return;
        case 0x1AC: // EPSETUPSR
            usb.epsetupsr &= ~value;
            return;
        case 0x1B0: { // EPPRIME
            int ep;
            for (ep = 0; ep < 4; ep++) {
                if (value & (1 << ep)) {
                    //printf("Priming endpoint %d for receive\n", ep);
                    struct usb_qh *qh = (struct usb_qh *)(intptr_t)phys_mem_ptr(usb.eplistaddr + (ep * 0x80), 0x30);
                    if (!qh)
                        error("USB: bad QH");
                    usb_prime(qh, 1 << ep);

                    usblink_complete_send(ep);
                }
                if (value & (0x10000 << ep)) {
                    //printf("Priming endpoint %d for transmit\n", ep);
                    struct usb_qh *qh = (struct usb_qh *)(intptr_t)phys_mem_ptr(usb.eplistaddr + (ep * 0x80) + 0x40, 0x30);
                    if (!qh)
                        error("USB: bad QH");

                    do {
                        usb_prime(qh, 0x10000 << ep);

                        uint32_t size = qh->overlay.flags >> 16 & 0x7FFF;
                        uint8_t *buf = (uint8_t*)(intptr_t)phys_mem_ptr(qh->overlay.bufptr[0], size);
                        usblink_receive(ep, buf, size);

                        usb_complete(qh, 0x10000 << ep, size);
                    } while(!(qh->overlay.next_td & 1));
                }
            }
            return;
        }
        case 0x1B4: // EPFLUSH
            usb.epsr &= ~value;
            // anything else that needs to be done? :/
            return;
        case 0x1BC: // EPCOMPLETE
            usb.epcomplete &= ~value;
            return;
        case 0x1C0: // EPCR0
        case 0x1C4: // EPCR1
        case 0x1C8: // EPCR2
        case 0x1CC: // EPCR3
            return;
    }
    bad_write_word(addr, value);
}

bool usb_suspend(emu_snapshot *snapshot)
{
    return snapshot_write(snapshot, &usb, sizeof(usb));
}

bool usb_resume(const emu_snapshot *snapshot)
{
    return snapshot_read(snapshot, &usb, sizeof(usb));
}
