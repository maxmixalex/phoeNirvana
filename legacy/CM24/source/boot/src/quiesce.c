/* SPDX-License-Identifier: MIT
 * Legacy ASIC 0x101 RAM-handoff preparation. IRQ/FIQ are already masked.
 * Refusals before the first device shutdown restore original gate values.
 * A failure after shutdown restarts the persistent original OS.
 */
#include <stdint.h>
#include "pn_platform_identity.h"
#include "pn_compressed_launch.h"
#include "pn_compressed.h"
#if defined(PN_CX64_LCD) || (defined(PN_PAIRED_DECODE) && defined(PN_LAUNCH_CM31_SERVICE))
#include "pn_boot_display_handoff.h"
#endif
#include "pn_watchdog_reset.h"
#include "pn_stage_record.h"
#define REG(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define LIMIT 2000000u
#ifndef PN_DRIVER_CX_A1
#define PN_DRIVER_CX_A1 0
#endif
static void drain(void) {
    uint32_t zero = 0;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(zero) : "memory");
}
#ifdef PN_WARM_ENTRY
#include "warm_power.h"
/* Never publish cold-boot diagnostics into SRAM owned by the old guest.
 * The warm caller resets immediately on any nonzero result. */
#define pn_stage_note(stage, a, b) ((void)0)
static int shutdown_error(uint32_t error, uint32_t a, uint32_t b) {
    (void)error;
    (void)a;
    (void)b;
    return 1;
}
#else
static void restart(uint32_t error, uint32_t detail0, uint32_t detail1) __attribute__((noreturn));
static void restart(uint32_t error, uint32_t detail0, uint32_t detail1) {
    pn_stage_failure(error, detail0, detail1);
    pn_watchdog_reset_original();
}
#define shutdown_error(error, a, b) (restart(error, a, b), 1)
#endif
static int wait_clear(uint32_t address, uint32_t mask) {
    for (uint32_t n = LIMIT; n; --n) if (!(REG(address) & mask)) return 1;
    return 0;
}
/* A fresh NAND operation raises a PL350 completion event. This bit is cleared
 * by an AXI data/status read; it is not the chip's current ready/busy level. */
static int nand_completed(void) {
    for (uint32_t n = LIMIT; n; --n) if (REG(0x8fff1000u) & 0x20) return 1;
    return 0;
}
static int nand_idle(struct pn_quiesce_diagnostic *diagnostic) {
    /* bit 0 describes SMC low power, not NAND busy. Do not issue a command to
     * an unverified low-power controller. Original CM3.1 status transactions
     * at 1006bfd0 use these exact 32-bit accesses; CX CAS4.5.5 at 1008c59c
     * also obtains ready from the returned NAND status bit 6. */
    diagnostic->raw_memc_status = REG(0x8fff1000u);
    diagnostic->valid_mask |= PN_QDIAG_MEMC;
    if (diagnostic->raw_memc_status & 1u) {
        diagnostic->reason = PN_QREASON_NAND_LOWPOWER;
        return 0;
    }
    REG(0x81000380u) = 0; /* READ STATUS 70h; never aborts an ongoing program. */
    drain();
    uint32_t status = 0;
    for (uint32_t n = LIMIT; n; --n) {
        status = REG(0x81280000u) & 0xffu;
        /* Fail is undefined while busy. WP (bit 7) is not a ready test. */
        if (status & 0x40u) {
            diagnostic->nand_status = status;
            diagnostic->valid_mask |= PN_QDIAG_NAND_STATUS;
            if ((status & 1u) || status == 0xffu) {
                diagnostic->reason = PN_QREASON_NAND_STATUS_FAIL;
                return 0;
            }
            return 1;
        }
    }
    diagnostic->nand_status = status;
    diagnostic->valid_mask |= PN_QDIAG_NAND_STATUS;
    diagnostic->reason = PN_QREASON_NAND_STATUS_TIMEOUT;
    return 0;
}
#ifndef PN_WARM_ENTRY
static int nand_identity(struct pn_quiesce_diagnostic *diagnostic) {
    /* The checked CM3.1 driver at 1006c94c issues READID without RESET,
     * then waits 65 ticks of the legacy 32kHz down-counter (900d0024).
     * IRQ masking does not stop this counter. Keep its modulo-16-bit
     * arithmetic, but bound a stopped-counter failure before LCD shutdown. */
    REG(0x81200480u) = 0;
    drain();
    uint32_t start = REG(0x900d0024u) & 0xffffu;
    diagnostic->delay_start = start;
    diagnostic->delay_end = start;
    diagnostic->valid_mask |= PN_QDIAG_READID_DELAY;
    uint32_t n;
    for (n = LIMIT; n; --n) {
        uint32_t current = REG(0x900d0024u) & 0xffffu;
        diagnostic->delay_end = current;
        if (((start - current) & 0xffffu) >= 65u) break;
    }
    if (!n) {
        /* Restore the original driver's normal STATUS protocol state,
         * even when the unrelated delay timer did not advance. */
        if (nand_idle(diagnostic)) diagnostic->reason = PN_QREASON_READID_DELAY;
        return 0;
    }
    volatile uint8_t *data = (volatile uint8_t *)0x81280000u;
    uint32_t manufacturer = *data, device = *data, cell = *data, extended = *data;
    /* Pack in read order so the dialog and the layout check use the same bytes. */
    diagnostic->nand_id = (manufacturer << 24) | (device << 16) | (cell << 8) | extended;
    diagnostic->valid_mask |= PN_QDIAG_NAND_ID;
    /* No reset/program/erase is needed for this identity read. Restore
     * STATUS before returning to the caller or proceeding to shutdown. */
    if (!nand_idle(diagnostic)) return 0;
    if (!pn_nand_matches_layout(diagnostic->nand_id, PN_DRIVER_CX_A1)) {
        diagnostic->reason = PN_QREASON_NAND_ID;
        return 0;
    }
    return 1;
}
#endif
static void restore_gates(uint32_t gate18, uint32_t gate20) {
    REG(0x900b0018u) = gate18;
    REG(0x900b0020u) = gate20;
    drain();
}
static int open_usb_clock(uint32_t port, struct pn_quiesce_diagnostic *diagnostic) {
    /* Original family-101 USB power path, CM3.1 100b4a4c/100b49e4:
     * power request -> ready -> controller access -> peripheral bus.
     * The two PMU registers do NOT use the same USB bit numbers. */
    uint32_t power = 4u << port;
    diagnostic->usb_port = port;
    REG(0x900b0020u) = REG(0x900b0020u) & ~power;
    drain();
    uint32_t n;
    for (n = LIMIT; n; --n) {
        diagnostic->usb_ready = REG(0x900b0028u);
        diagnostic->valid_mask |= PN_QDIAG_USB_CLOCK;
        if (diagnostic->usb_ready & power) break;
    }
    if (!n) {
        diagnostic->reason = PN_QREASON_USB_CLOCK;
        return 0;
    }
    REG(0x900b0020u) = REG(0x900b0020u) & ~(0x400u << port);
    REG(0x900b0018u) = REG(0x900b0018u) & ~(0x20u << port);
    drain();
    return 1;
}
static int stop_usb(uint32_t base) {
    uint32_t mode = REG(base + 0x1a8) & 3;
    uint32_t command = REG(base + 0x140);
    if (mode == 0) {
        /* Idle mode is accepted only when run/prime/endpoint state is idle.
         * An unknown-mode snapshot with active endpoints is not accepted. */
        return !(command & 1) && !REG(base + 0x1b0) && !REG(base + 0x1b8);
    }
    if (mode != 2 && mode != 3) return 0;
    REG(base + 0x148) = 0;
    if (mode == 2) {
        /* Peripheral mode: drain all endpoint primes before stopping. */
        uint32_t endpoints = REG(base + 0x124) & 31u;
        if (!endpoints || endpoints > 16) return 0;
        uint32_t endpoint_mask = (1u << endpoints) - 1u;
        endpoint_mask |= endpoint_mask << 16;
        uint32_t attempts;
        for (attempts = 0; attempts < 8; ++attempts) {
            REG(base + 0x1b4) = endpoint_mask;
            drain();
            if (!wait_clear(base + 0x1b4, endpoint_mask)) return 0;
            if (!REG(base + 0x1b0) && !REG(base + 0x1b8)) break;
        }
        if (attempts == 8) return 0;
    }
    command &= ~1u;
    REG(base + 0x140) = command;
    drain();
    if (mode == 3) {
        /* Host mode: HCHalted must acknowledge stop before reset. */
        uint32_t n;
        for (n = LIMIT; n; --n) if (REG(base + 0x144) & 0x1000u) break;
        if (!n) return 0;
    }
    REG(base + 0x140) = command | 2;
    drain();
    return wait_clear(base + 0x140, 2);
}
#ifdef PN_WARM_ENTRY
static uint32_t usb_drained;
int pw_usb_drain(void) {
    struct pn_quiesce_diagnostic diagnostic = {0};
    uint32_t gate18 = REG(0x900b0018u), gate20 = REG(0x900b0020u);
    int ok = open_usb_clock(0, &diagnostic) && open_usb_clock(1, &diagnostic) &&
             stop_usb(0xb0000000u) && stop_usb(0xb4000000u);
    restore_gates(gate18, gate20);
    usb_drained = ok;
    return ok;
}
static int quiesce_devices(struct pn_quiesce_diagnostic *diagnostic) {
    /* The old guest has closed the inner disk, unmounted the host, and
     * proved that its physical driver has returned. No stock OS code is
     * present. The live display is carried across the transition. */
    if ((REG(0x900a0000u) & 0x00ffffffu) != 0x101u) return 1;
#else
#ifdef PN_CX64_LCD
#include "pn_legacy_lcd_context.h"
/* Keep the original controller scanning while the SRAM decoder takes over.
 * A W panel uses a different command bus. Never issue the CM off sequence
 * on a live CX or change its PWM/clock just to query panel state. */
static int lcd_live(uint32_t model) {
    uint32_t fb = REG(0xc0000010u);
    return model == 1u && (REG(0xc0000018u) & 0xebfu) == 0x82du &&
           pn_lcd_stride(REG(0xc0000000u), REG(0xc0000004u), REG(0xc0000008u)) &&
           !(fb & 7u) && fb >= PNCP_OUTPUT_BASE && fb <= PNCP_INPUT_END - PNDA_FRAME_BYTES;
}
#else
/* The original CM3.1 color-panel off path at 102df574 first writes PWM=100,
 * sends the 16-bit SPI frame 07ee, waits 15ms, clears LCDPwr, waits 100ms,
 * then clears LCDEN. Stopping PL111 alone leaves out the panel command.
 * Keep this host-side transaction independent of OS services: IRQ/FIQ are
 * masked here, and the original SPI service contains unbounded waits.
 * This is the same bounded PL022 transaction used by legacy_lcd_spi.c;
 * it never changes GPIO or assumes GPIO23 is a chip-select/power rail. */
#define LCD_SSP 0x90040000u
#define LCD_CLOCK_FIELDS 0xc01ff1feu
#define LCD_POLL_READS 4096u
struct lcd_shutdown {
    uint32_t clock, cpsr, scr;
    uint32_t gate, power, cr0, cr1, prescale, imsc;
};
static void lcd_restore_gates(const struct lcd_shutdown *s) {
    /* Preserve all unrelated bits, including the watchdog clock opened
     * after the reversible preparation and the USB clocks opened earlier. */
    REG(0x900a0004u) = (REG(0x900a0004u) & ~0x800u) | (s->power & 0x800u);
    REG(0x900b0018u) = (REG(0x900b0018u) & ~1u) | (s->gate & 1u);
    drain();
}
static void lcd_open_gates(void) {
    /* Original CM3.1 100b1668: APB bit0, then ASIC bit800. */
    REG(0x900b0018u) &= ~1u;
    REG(0x900a0004u) &= ~0x800u;
    drain();
}
static int lcd_clock_unchanged(const struct lcd_shutdown *s) {
    return !(((REG(0x900b0000u) ^ s->clock) |
              (REG(0x900b0024u) ^ s->clock)) & LCD_CLOCK_FIELDS);
}
static uint32_t lcd_divide_small(uint32_t numerator, uint32_t denominator) {
    /* Callers establish 1 <= denominator <= 254. Exactly 32 iterations;
     * the partial remainder is < 2*denominator and cannot overflow. Keep
     * this movable launcher independent of non-PIC libgcc divide helpers. */
    uint32_t quotient = 0, remainder = 0;
    for (unsigned bit = 0; bit < 32u; ++bit) {
        remainder = (remainder << 1) | (numerator >> 31);
        numerator <<= 1;
        quotient <<= 1;
        if (remainder >= denominator) { remainder -= denominator; quotient |= 1u; }
    }
    return quotient;
}
static int lcd_prepare(struct lcd_shutdown *s) {
    uint32_t requested, current, budget = LCD_POLL_READS;
    do {
        requested = REG(0x900b0000u);
        current = REG(0x900b0024u);
        if (!((requested ^ current) & LCD_CLOCK_FIELDS)) break;
    } while (--budget);
    if (!budget) return 0;
    s->clock = current;
    /* Original selector3/APB arithmetic (CM3.1 100b1a88..100b1b10),
     * using effective/current after checking the requested clock agrees.
     * No fixed model frequency: the physical 00561002 word is supported. */
    uint32_t hz;
    if (current & 0x100u) {
        hz = 48000000u >> ((current >> 30) + 2u);
    } else {
        uint32_t divisor = current & 0xfeu;
        uint32_t multiplier = (current >> 15) & 0x3fu;
        if (!divisor || !multiplier) return 0;
        hz = lcd_divide_small(lcd_divide_small(6000000u * multiplier, divisor),
                              ((current >> 12) & 7u) + 1u) >> 1;
    }
    if (!hz) return 0;
    uint32_t best = UINT32_MAX;
    s->cpsr = s->scr = 0;
    for (uint32_t c = 2; c <= 254u; c += 2u) {
        for (uint32_t d = 1; d <= 256u; ++d) {
            if ((uint64_t)1000000u * c * d >= hz) {
                uint32_t product = c * d;
                if (product < best) { best = product; s->cpsr = c; s->scr = d - 1u; }
                break;
            }
        }
    }
    if (best == UINT32_MAX || !lcd_clock_unchanged(s)) return 0;
    s->gate = REG(0x900b0018u);
    s->power = REG(0x900a0004u);
    lcd_open_gates();
    s->cr0 = REG(LCD_SSP);
    s->cr1 = REG(LCD_SSP + 4u);
    s->prescale = REG(LCD_SSP + 0x10u);
    s->imsc = REG(LCD_SSP + 0x14u);
    uint32_t dma = REG(LCD_SSP + 0x24u), sr = REG(LCD_SSP + 0x0cu);
    /* Borrow only a disabled SSP with empty TX/RX and no pending DMA.
     * Refusal has not changed PWM, panel, controller or SSP configuration. */
    int idle = !(s->cr1 & 2u) && !(dma & 3u) && (sr & 0x15u) == 1u;
    lcd_restore_gates(s);
    return idle && lcd_clock_unchanged(s);
}
static int lcd_status(uint32_t mask, uint32_t expected) {
    for (uint32_t n = LCD_POLL_READS; n; --n)
        if ((REG(LCD_SSP + 0x0cu) & mask) == expected) return 1;
    return 0;
}
static int lcd_wait_ticks(uint32_t duration) {
    /* The original 32kHz down-counter is independent of IRQ delivery and
     * CPU clock. Ceil(15ms*32768)=492, ceil(100ms*32768)=3277. Bound both
     * a frozen counter and total reads; an iteration count is not a delay. */
    uint32_t start = REG(0x900d0024u) & 0xffffu, last = start, unchanged = 0;
    uint32_t budget = (duration + 1u) * LCD_POLL_READS;
    while (budget--) {
        uint32_t now = REG(0x900d0024u) & 0xffffu;
        if (((start - now) & 0xffffu) >= duration) return 1;
        if (now == last) {
            if (++unchanged >= LCD_POLL_READS) return 0;
        } else { last = now; unchanged = 0; }
    }
    return 0;
}
static void lcd_stop(const struct lcd_shutdown *s) {
    /* This is the first irreversible display operation. Every subsequent
     * failure resets to the persistent original OS, never returns to it with
     * a half-stopped panel or claims a queued PL022 frame was rolled back. */
    pn_stage_note(PN_STAGE_LCD_START, s->clock, 0);
    REG(0x900f0020u) = 0x100u;
    drain();
    if (!lcd_clock_unchanged(s)) restart(PN_STAGE_ERROR_LCD_CLOCK, s->clock, 0);
    lcd_open_gates();
    uint32_t sr = REG(LCD_SSP + 0x0cu);
    if ((REG(LCD_SSP + 4u) & 2u) || (REG(LCD_SSP + 0x24u) & 3u) ||
        (sr & 0x15u) != 1u) restart(PN_STAGE_ERROR_LCD_STATE, sr, s->cr1);
    REG(LCD_SSP + 4u) = s->cr1 & ~7u;
    REG(LCD_SSP + 0x14u) = s->imsc & ~15u;
    REG(LCD_SSP + 0x10u) = s->cpsr;
    REG(LCD_SSP) = 0xcfu | (s->scr << 8); /* 16 bits, SPO=SPH=1, master. */
    drain();
    if (!lcd_status(2u, 2u)) restart(PN_STAGE_ERROR_LCD_TX, 2, 2);
    REG(LCD_SSP + 8u) = 0x07eeu;
    REG(LCD_SSP + 4u) = (s->cr1 & ~7u) | 2u;
    drain();
    if (!lcd_status(4u, 4u)) restart(PN_STAGE_ERROR_LCD_RX, 4, 4);
    (void)REG(LCD_SSP + 8u);
    if (!lcd_status(0x11u, 1u) || (REG(LCD_SSP + 0x0cu) & 4u))
        restart(PN_STAGE_ERROR_LCD_BUSY, 0x11, 1);
    pn_stage_note(PN_STAGE_LCD_FRAME_COMPLETE, 0x07ee, 0);
    REG(LCD_SSP + 4u) &= ~2u;
    drain();
    REG(LCD_SSP) = s->cr0;
    REG(LCD_SSP + 0x10u) = s->prescale;
    REG(LCD_SSP + 0x14u) = s->imsc;
    REG(LCD_SSP + 4u) = s->cr1;
    lcd_restore_gates(s);
    if (!lcd_wait_ticks(492u)) restart(PN_STAGE_ERROR_LCD_DELAY15, 492, 0);
    REG(0xc0000018u) &= ~0x800u;
    drain();
    if (!lcd_wait_ticks(3277u)) restart(PN_STAGE_ERROR_LCD_DELAY100, 3277, 0);
    REG(0xc0000018u) &= ~1u;
    drain();
    pn_stage_note(PN_STAGE_LCD_OFF, 0, 0);
}
#endif
int pn_quiesce(struct pn_quiesce_diagnostic *diagnostic, uint32_t model) {
    pn_stage_note(PN_STAGE_QUIESCE_PREFLIGHT, 0, 0);
    volatile uint8_t *record = (volatile uint8_t *)diagnostic;
    for (uint32_t n = 0; n < sizeof(*diagnostic); ++n) record[n] = 0;
    diagnostic->version = PN_QUIESCE_DIAG_VERSION;
    diagnostic->raw_asic = REG(0x900a0000u);
    diagnostic->valid_mask = PN_QDIAG_ASIC;
    if ((diagnostic->raw_asic & 0x00ffffffu) != 0x101u) {
        diagnostic->reason = PN_QREASON_ASIC_FAMILY;
        return 1;
    }
    uint32_t signature = REG(0x10000020u);
    uint32_t active, code, bytes, crc, nand_code, nand_bytes, nand_crc;
    switch (signature) {
#define PN_SHUTDOWN(sig, board, read, adc, c, n, sum, nc, nn, nsum) \
    case sig: \
        if (model != PN_BOARD_MODEL(board)) goto unsupported; \
        active = adc; code = c; bytes = n; crc = sum; \
        nand_code = nc; nand_bytes = nn; nand_crc = nsum; \
        break;
    PN_STOCK_PROFILES(PN_SHUTDOWN)
#undef PN_SHUTDOWN
    default:
    unsupported:
        diagnostic->reason = PN_QREASON_OS_PROFILE;
        return 2;
    }
    diagnostic->adc_active = REG(active);
    diagnostic->valid_mask |= PN_QDIAG_ADC_ACTIVE;
    if (diagnostic->adc_active) {
        diagnostic->reason = PN_QREASON_ADC_ACTIVE;
        return 2;
    }
    diagnostic->adc_crc_actual = pncp_crc32((const void *)(uintptr_t)code, bytes);
    diagnostic->adc_crc_expected = crc;
    diagnostic->valid_mask |= PN_QDIAG_ADC_CRC;
    if (diagnostic->adc_crc_actual != crc) {
        diagnostic->reason = PN_QREASON_ADC_CRC;
        return 2;
    }
    /* These immutable code/constant windows include the complete parallel
     * NAND dispatch and read/program/erase/status paths. The checked stock
     * drivers submit ordinary program-confirm 10h, not cache-program 15h;
     * therefore status bit 6 describes completion of their outstanding work.
     * This is an identity check, not a claim about modified resident drivers. */
    diagnostic->nand_crc_actual = pncp_crc32((const void *)(uintptr_t)nand_code, nand_bytes);
    diagnostic->nand_crc_expected = nand_crc;
    diagnostic->valid_mask |= PN_QDIAG_NAND_CRC;
    if (diagnostic->nand_crc_actual != nand_crc) {
        diagnostic->reason = PN_QREASON_NAND_CRC;
        return 1;
    }
#endif
    uint32_t gate20 = REG(0x900b0020u), gate18 = REG(0x900b0018u);
    diagnostic->gate18 = gate18;
    diagnostic->gate20 = gate20;
    diagnostic->valid_mask |= PN_QDIAG_GATES;
    if ((gate20 ^ gate18) & 0x10u) {
        diagnostic->reason = PN_QREASON_ADC_GATES;
        return 2;
    }
    /* Exact CM3.1 driver order: open 0020 then 0018, preserving other bits.
     * Inspect real registers while the original OS buffers are still intact.
     * No ADC command or guessed abort is issued. */
    REG(0x900b0020u) = gate20 & ~0x10u;
    REG(0x900b0018u) = gate18 & ~0x10u;
    drain();
    int idle = 1;
    for (uint32_t channel = 0; channel < 7; ++channel) {
        uint32_t base = 0xc4000100u + channel * 0x20;
        uint32_t command = REG(base), count = REG(base + 8), destination = REG(base + 12);
        if (command != 0 || count != 1 || destination != 0) {
            if (idle) {
                diagnostic->channel = channel;
                diagnostic->channel_command = command;
                diagnostic->channel_count = count;
                diagnostic->channel_destination = destination;
                diagnostic->valid_mask |= PN_QDIAG_ADC_CHANNEL;
            }
            idle = 0;
        }
    }
    /* Exact driver close order. Inconsistent or unknown states never proceed. */
    REG(0x900b0018u) = gate18;
    REG(0x900b0020u) = gate20;
    drain();
    if (!idle) {
        diagnostic->reason = PN_QREASON_ADC_CHANNEL;
        return 2;
    }
    /* All reversible ADC checks precede the first NAND command. The r914
     * caller has masked interrupts; its original synchronous NAND operations
     * and our file closes have returned. Those read/program/erase drivers
     * themselves finish in STATUS mode. Refusal here issues no NAND reset,
     * write-protect change, LCD shutdown or USB shutdown. */
    if (!nand_idle(diagnostic)) return 1;
#ifndef PN_WARM_ENTRY
    if (!nand_identity(diagnostic)) return 1;
#endif
    /* A failed power/ready handshake is still reversible. Do not touch
     * either USB register bank until its clocks are known accessible. */
#ifdef PN_WARM_ENTRY
    if (!usb_drained)
#endif
    if (!open_usb_clock(0, diagnostic) || !open_usb_clock(1, diagnostic)) {
        restore_gates(gate18, gate20);
        return 1;
    }
#ifndef PN_WARM_ENTRY
#ifdef PN_CX64_LCD
    if (!lcd_live(model)) {
#else
    struct lcd_shutdown panel;
    if (!lcd_prepare(&panel)) {
#endif
        diagnostic->reason = PN_QREASON_LCD_PREFLIGHT;
        restore_gates(gate18, gate20);
        return 1;
    }

    /* From here a shutdown failure resets to the original flash-resident OS. */
#ifdef PN_LAUNCH_CM31_SERVICE
    pncm31_launcher_pause_charge();
#endif
#endif
    pn_watchdog_enable_clock();
    REG(0x90060c00u) = 0x1acce551u;
    REG(0x90060008u) = 0;
    REG(0x9006000cu) = 1;
#if !defined(PN_CX64_LCD) && !defined(PN_WARM_ENTRY)
    /* Keep a compatible single TFT scanning the original frame. Nothing
     * reuses that frame until the SRAM owner has switched both bases. */
#if defined(PN_PAIRED_DECODE) && defined(PN_LAUNCH_CM31_SERVICE)
    uint32_t fb = REG(0xc0000010u);
    int carry = model == 2u && (REG(0xc0000018u) & 0xebfu) == 0x82du &&
        !(fb & 7u) && fb >= PNCP_OUTPUT_BASE && fb <= PNCP_INPUT_END - PNDA_FRAME_BYTES;
#else
    (void)model;
    int carry = 0;
#endif
    if (!carry) lcd_stop(&panel);
#endif
    /* Clocks were opened and acknowledged before the display handoff. Drain each
     * actual controller while the original buffers are still intact.
     * Gating alone is never evidence that an earlier DMA completed. */
#ifdef PN_WARM_ENTRY
    if (!usb_drained)
#endif
    {
    pn_stage_note(PN_STAGE_USB0, 0xb0000000u, 0);
    if (!stop_usb(0xb0000000u)) {
        restore_gates(gate18, gate20);
        return shutdown_error(PN_STAGE_ERROR_USB0, 0xb0000000u, 0);
    }
    pn_stage_note(PN_STAGE_USB1, 0xb4000000u, 0);
    if (!stop_usb(0xb4000000u)) {
        restore_gates(gate18, gate20);
        return shutdown_error(PN_STAGE_ERROR_USB1, 0xb4000000u, 0);
    }
    pn_stage_note(PN_STAGE_USB_DRAINED, 0, 0);
    restore_gates(gate18, gate20);
    }
    pn_stage_note(PN_STAGE_NAND_FINAL_STATUS, 0, 0);
    if (!nand_idle(diagnostic))
        return shutdown_error(PN_STAGE_ERROR_NAND_STATUS, diagnostic->reason, diagnostic->nand_status);
    /* Geometry was checked before shutdown. RESET now establishes the
     * donor's initial protocol state after all previous work completed. */
    pn_stage_note(PN_STAGE_NAND_RESET, 0xff, 0);
    REG(0x81000000u + (0xffu << 3)) = 0;
    if (!nand_completed()) return shutdown_error(PN_STAGE_ERROR_NAND_RESET, 0xff, 0);
    REG(0x8fff1204u) = 0;
    drain();
    pn_stage_note(PN_STAGE_QUIESCE_DONE, 0, 0);
    return 0;
}

#ifdef PN_WARM_ENTRY
int pw_devices_stop(void) {
    struct pn_quiesce_diagnostic diagnostic = {0};
    return quiesce_devices(&diagnostic) == 0;
}
#endif
