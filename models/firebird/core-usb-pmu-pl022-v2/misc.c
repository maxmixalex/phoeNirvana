#include <stdio.h>
#include <string.h>
#include <time.h>
#include "emu.h"
#include "interrupt.h"
#include "schedule.h"
#include "misc.h"
#include "keypad.h"
#include "flash.h"
#include "mem.h"

uint32_t pn_cm_identity_profile = PN_CM_IDENTITY_UNSET;
uint32_t pn_cx_asic = 0x101u;

// Miscellaneous hardware modules deemed too trivial to get their own files

/* 8FFF0000 */
void sdramctl_write_word(uint32_t addr, uint32_t value) {
    switch (addr - 0x8FFF0000) {
        case 0x00: return;
        case 0x04: return;
        case 0x08: return;
        case 0x0C: return;
        case 0x10: return;
        case 0x14: return;
    }
    bad_write_word(addr, value);
}

static memctl_cx_state memctl_cx;

uint32_t nandctl_cx_read_word(uint32_t addr)
{
    switch(addr - 0x8FFF1000)
    {
    case 0x000: return 0x20; // memc_status (raw interrupt bit set when flash op complete?)
    case 0x004: return 0x56; // memif_cfg
    case 0x300: return 0x00; // ecc_status
    case 0x304: return memctl_cx.nandctl_ecc_memcfg; // ecc_memcfg
    case 0xFE0: return 0x51;
    case 0xFE4: return 0x13;
    case 0xFE8: return 0x34;
    case 0xFEC: return 0x00;
    }
    return bad_read_word(addr);
}

void nandctl_cx_write_word(uint32_t addr, uint32_t value)
{
    pn_audit_controller(addr, value);
    switch(addr - 0x8FFF1000)
    {
    case 0x008: return; // memc_cfg_set
    case 0x00C: return; // memc_cfg_clr
    case 0x010: return; // direct_cmd
    case 0x014: return; // set_cycles
    case 0x018: return; // set_opmode
    case 0x204: nand.nand_writable = value & 1; return;
    case 0x304: memctl_cx.nandctl_ecc_memcfg = value; return;
    case 0x308: return; // ecc_memcommand1
    case 0x30C: return; // ecc_memcommand2
    }
    bad_write_word(addr, value);
}

void memctl_cx_reset(void) {
    memctl_cx.status = 0;
    memctl_cx.config = 0;
    memctl_cx.nandctl_ecc_memcfg = 0;
}
uint32_t memctl_cx_read_word(uint32_t addr) {
    if(addr >= 0x8FFF1000)
        return nandctl_cx_read_word(addr);

    switch (addr - 0x8FFF0000) {
        case 0x0000: return memctl_cx.status | 0x80;
        case 0x000C: return memctl_cx.config;
        case 0x0FE0: return 0x40;
        case 0x0FE4: return 0x13;
        case 0x0FE8: return 0x14;
        case 0x0FEC: return 0x00;
    }
    return bad_read_word(addr);
}
void memctl_cx_write_word(uint32_t addr, uint32_t value) {
    if(addr >= 0x8FFF1000)
        return nandctl_cx_write_word(addr, value);

    switch (addr - 0x8FFF0000) {
        case 0x0004:
            switch (value) {
                case 0: memctl_cx.status = 1; return; // go
                case 1: memctl_cx.status = 3; return; // sleep
                case 2: case 3: memctl_cx.status = 2; return; // wakeup, pause
                case 4: memctl_cx.status = 0; return; // configure
            }
            break;
        case 0x0008: return;
        case 0x000C: memctl_cx.config = value; return;
        case 0x0010: return; // refresh_prd
        case 0x0018: return; // t_dqss
        case 0x0028: return; // t_rcd
        case 0x002C: return; // t_rfc
        case 0x0030: return; // t_rp
        case 0x0104: return;
        case 0x0200: return;
    }
    bad_write_word(addr, value);
}

/* 90000000 */
struct gpio_state gpio;

void gpio_reset() {
    memset(&gpio, 0, sizeof gpio);
    gpio.direction.w = 0xFFFFFFFFFFFFFFFF;
    gpio.output.w    = 0x0000000000000000;

    gpio.input.w     = 0x00001000071F001F;
    touchpad_gpio_reset();
}
uint32_t gpio_read(uint32_t addr) {
    int port = addr >> 6 & 7;
    switch (addr & 0x3F) {
        case 0x04: return 0;
        case 0x08: return 0;
        case 0x10: return gpio.direction.b[port];
        case 0x14: return gpio.output.b[port];
        case 0x18: return gpio.input.b[port] | gpio.output.b[port];
        case 0x1C: return gpio.invert.b[port];
        case 0x20: return gpio.sticky.b[port];
        case 0x24: return gpio.unknown_24.b[port];
    }
    return bad_read_word(addr);
}
void gpio_write(uint32_t addr, uint32_t value) {
    /* Match the eight serialized/readable ports. CM stock power code uses
     * port 5 (90000154); masking to two bits silently writes port 1 instead.
     * The wide, byte-limited change mask also avoids shifts >= 32 for ports
     * 4..7 and keeps touchpad notification on port 0 bits 1/3 only. */
    int port = addr >> 6 & 7;
    uint64_t change;
    switch (addr & 0x3F) {
        /* Interrupt handling not implemented */
        case 0x04: return;
        case 0x08: return;
        case 0x0C: return;
        case 0x10:
            change = (uint64_t)(gpio.direction.b[port] ^ (uint8_t)value) << (8*port);
            gpio.direction.b[port] = value;
            if (change & 0xA)
                touchpad_gpio_change();
            return;
        case 0x14:
            change = (uint64_t)(gpio.output.b[port] ^ (uint8_t)value) << (8*port);
            gpio.output.b[port] = value;
            if (change & 0xA)
                touchpad_gpio_change();
            return;
        case 0x1C: gpio.invert.b[port] = value; return;
        case 0x20: gpio.sticky.b[port] = value; return;
        case 0x24: gpio.unknown_24.b[port] = value; return;
    }
    bad_write_word(addr, value);
}

/* 90010000, 900C0000, 900D0000 */
static timer_state timer;
#define ADDR_TO_TP(addr) (&timer.pairs[((addr) >> 16) % 5])

uint32_t timer_read(uint32_t addr) {
    struct timerpair *tp = ADDR_TO_TP(addr);
    cycle_count_delta = 0; // Avoid slowdown by fast-forwarding through polling loops
    switch (addr & 0x003F) {
        case 0x00: return tp->timers[0].value;
        case 0x04: return tp->timers[0].divider;
        case 0x08: return tp->timers[0].control;
        case 0x0C: return tp->timers[1].value;
        case 0x10: return tp->timers[1].divider;
        case 0x14: return tp->timers[1].control;
        case 0x18: case 0x1C: case 0x20: case 0x24: case 0x28: case 0x2C:
            return tp->completion_value[((addr & 0x3F) - 0x18) >> 2];
    }
    return bad_read_word(addr);
}
void timer_write(uint32_t addr, uint32_t value) {
    struct timerpair *tp = ADDR_TO_TP(addr);
    switch (addr & 0x003F) {
        case 0x00: tp->timers[0].start_value = tp->timers[0].value = value; return;
        case 0x04: tp->timers[0].divider = value; return;
        case 0x08: tp->timers[0].control = value & 0x1F; return;
        case 0x0C: tp->timers[1].start_value = tp->timers[1].value = value; return;
        case 0x10: tp->timers[1].divider = value; return;
        case 0x14: tp->timers[1].control = value & 0x1F; return;
        case 0x18: case 0x1C: case 0x20: case 0x24: case 0x28: case 0x2C:
            tp->completion_value[((addr & 0x3F) - 0x18) >> 2] = value; return;
        case 0x30: return;
    }
    bad_write_word(addr, value);
}
static void timer_int_check(struct timerpair *tp) {
    int_set(INT_TIMER0 + (tp - timer.pairs), tp->int_status & tp->int_mask);
}
void timer_advance(struct timerpair *tp, int ticks) {
    struct timer *t;
    for (t = &tp->timers[0]; t != &tp->timers[2]; t++) {
        int newticks;
        if (t->control & 0x10)
            continue;
        for (newticks = t->ticks + ticks; newticks > t->divider; newticks -= (t->divider + 1)) {
            int compl = t->control & 7;
            t->ticks = 0;

            if (compl == 0 && t->value == 0)
                /* nothing */;
            else if (compl != 0 && compl != 7 && t->value == tp->completion_value[compl - 1])
                t->value = t->start_value;
            else
                t->value += (t->control & 8) ? +1 : -1;

            if (t == &tp->timers[0]) {
                for (compl = 0; compl < 6; compl++) {
                    if (t->value == tp->completion_value[compl]) {
                        tp->int_status |= 1 << compl;
                        timer_int_check(tp);
                    }
                }
            }
        }
        t->ticks = newticks;
    }
}
static void timer_event(int index) {
    // TODO: should use seperate schedule item for each timer,
    //       only fired on significant events
    event_repeat(index, 1);
    timer_advance(&timer.pairs[0], 703);
    timer_advance(&timer.pairs[1], 1);
    timer_advance(&timer.pairs[2], 1);
}
void timer_reset() {
    memset(timer.pairs, 0, sizeof timer.pairs);
    int i;
    for (i = 0; i < 3; i++) {
        timer.pairs[i].timers[0].control = 0x10;
        timer.pairs[i].timers[1].control = 0x10;
    }
    sched.items[SCHED_TIMERS].clock = CLOCK_32K;
    sched.items[SCHED_TIMERS].proc = timer_event;
}

/* 90030000: 4KiB of some kind of memory */
static fastboot_state fastboot;

uint32_t fastboot_cx_read(uint32_t addr) {
    if((addr & 0xFFFF) >= 0x1000)
        return bad_read_word(addr); // On HW it repeats

    return fastboot.mem[(addr & 0xFFF) >> 2];
}
void fastboot_cx_write(uint32_t addr, uint32_t value) {
    if((addr & 0xFFFF) >= 0x1000)
        return bad_write_word(addr, value);

    // TODO: This isn't cleared on resets, but should be cleared
    // eventually, probably on restarts?
    fastboot.mem[(addr & 0xFFF) >> 2] = value;
}

/* PL022 functional validation profile. No panel model, electrical timing,
 * DMA engine or external interrupt delivery is implied. */
static pn_pl022_state pn_ssp;
const pn_pl022_state *pn_pl022_observe(void) { return &pn_ssp; }
static bool pn_ssp_applies(void) { return emulate_cx && !emulate_cx2; }
static void pn_ssp_fail(const char *reason, uint32_t addr, uint32_t value,
                        uint32_t width, int writing) {
    pn_pl022_fault(reason, addr, value, width, writing);
}
void pn_pl022_reset(void) {
    memset(&pn_ssp, 0, sizeof pn_ssp);
    pn_ssp.known = pn_ssp.origin = pn_ssp.asic_known = pn_ssp.asic_origin = 1;
    /* Conservative model assumption, NOT a known physical reset value. */
    pn_ssp.asic_power = 0x800;
}
uint32_t pn_pl022_status(void) {
    return (pn_ssp.tx_count ? 0x10u : 1u)
        | (pn_ssp.tx_count < 8 ? 2u : 0u)
        | (pn_ssp.rx_count ? 4u : 0u)
        | (pn_ssp.rx_count == 8 ? 8u : 0u);
}
uint32_t pn_pl022_raw_interrupts(void) {
    return (pn_ssp.overrun ? 1u : 0u) | (pn_ssp.rx_count >= 4 ? 4u : 0u)
        | (pn_ssp.tx_count <= 4 ? 8u : 0u);
}
void pn_pl022_apb_guard(uint32_t addr, uint32_t width, int writing) {
    if (!pn_ssp_applies()) return;
    if ((addr & 0xffff0000u) != 0x90040000u &&
        (addr & ~3u) != 0x900a0004u) return;
    if (width != 4 || (addr & 3))
        pn_ssp_fail("unsupported-access-width-or-alignment", addr, 0, width, writing);
}
uint32_t pn_pl022_asic_read(uint32_t addr) {
    if (!pn_ssp_applies()) return 0;
    if (addr != 0x900a0004u)
        pn_ssp_fail("unsupported-asic-address-alias", addr, 0, 4, 0);
    if (!pn_ssp.asic_known)
        pn_ssp_fail("unknown-asic-state-from-legacy-snapshot", addr, 0, 4, 0);
    return pn_ssp.asic_power; /* Other bits retain upstream unmodeled zero reads. */
}
void pn_pl022_asic_write(uint32_t addr, uint32_t value) {
    if (!pn_ssp_applies()) return;
    if (addr != 0x900a0004u)
        pn_ssp_fail("unsupported-asic-address-alias", addr, value, 4, 1);
    pn_ssp.asic_power = value & 0x800u;
    pn_ssp.asic_known = 1;
    pn_ssp.asic_origin = 2; /* Actual CPU write, not a host state setter. */
    pn_pl022_event(2, pn_ssp.asic_power, 1, 0);
    /* Opening/closing a gate never flushes or manufactures a completed frame. */
}
static void pn_ssp_access(uint32_t addr, uint32_t value, int writing) {
    pn_pl022_apb_guard(addr, 4, writing);
    if (addr < 0x90040000u || addr > 0x90040024u)
        pn_ssp_fail("unsupported-register-address", addr, value, 4, writing);
    if (!pn_ssp.known)
        pn_ssp_fail("unknown-ssp-state-from-legacy-snapshot", addr, value, 4, writing);
    if (!pn_ssp.asic_known)
        pn_ssp_fail("unknown-asic-state-from-legacy-snapshot", addr, value, 4, writing);
    if ((pmu.disable & 1u) || pn_ssp.asic_power)
        pn_ssp_fail("ssp-gate-closed", addr, value, 4, writing);
}
static bool pn_ssp_configuration_valid(const pn_pl022_state *s) {
    return (s->cr0 & 15u) >= 3 && !(s->cr0 & 0x30u)
        && !(s->cr1 & 4u) && s->cpsr >= 2 && s->cpsr <= 254;
}
static void pn_ssp_external_paths(uint32_t addr, uint32_t value, int writing) {
    if ((pn_ssp.imsc & 2u) || (pn_ssp.imsc & pn_pl022_raw_interrupts()))
        pn_ssp_fail("unsupported-irq-or-timeout-path", addr, value, 4, writing);
    if ((pn_ssp.cr1 & 2u) && pn_ssp.dmacr)
        pn_ssp_fail("unsupported-dma-path", addr, value, 4, writing);
}
static void pn_ssp_advance(uint32_t addr, uint32_t value) {
    if (!(pn_ssp.cr1 & 2u) || !pn_ssp.tx_count) return;
    /* No frame progression on SR reads, closed gates, or disabled SSE. */
    if ((pmu.disable & 1u) || pn_ssp.asic_power) return;
    if (!pn_ssp_configuration_valid(&pn_ssp))
        pn_ssp_fail("unsupported-or-invalid-frame-configuration", addr, value, 4, 1);
    pn_ssp_external_paths(addr, value, 1);
    const unsigned bits = (pn_ssp.cr0 & 15u) + 1u;
    const uint32_t mask = (1u << bits) - 1u;
    while (pn_ssp.tx_count) {
        const unsigned index = pn_ssp.tx_head;
        const uint16_t sent = pn_ssp.tx[index] & mask;
        pn_ssp.tx[index] = 0;
        pn_ssp.tx_head = (index + 1) & 7;
        if (!--pn_ssp.tx_count) pn_ssp.tx_head = 0;
        const bool known = (pn_ssp.cr1 & 1u) != 0;
        if (pn_ssp.rx_count == 8) pn_ssp.overrun = 1;
        else {
            const unsigned tail = (pn_ssp.rx_head + pn_ssp.rx_count) & 7;
            pn_ssp.rx[tail] = known ? sent : 0;
            pn_ssp.rx_known = (pn_ssp.rx_known & ~(1u << tail)) | (known ? 1u << tail : 0u);
            ++pn_ssp.rx_count;
        }
        pn_pl022_event(0, sent, known, bits);
        pn_ssp_external_paths(addr, value, 1);
    }
}
uint32_t spi_cx_read(uint32_t addr) {
    pn_ssp_access(addr, 0, 0);
    pn_ssp_external_paths(addr, 0, 0);
    switch (addr - 0x90040000u) {
    case 0x00: return pn_ssp.cr0;
    case 0x04: return pn_ssp.cr1;
    case 0x08: {
        if (!pn_ssp.rx_count) pn_ssp_fail("rx-fifo-empty-read", addr, 0, 4, 0);
        const unsigned index = pn_ssp.rx_head;
        const uint32_t value = pn_ssp.rx[index];
        const unsigned known = (pn_ssp.rx_known >> index) & 1u;
        pn_ssp.rx[index] = 0;
        pn_ssp.rx_known &= ~(1u << index);
        pn_ssp.rx_head = (index + 1) & 7;
        if (!--pn_ssp.rx_count) pn_ssp.rx_head = 0;
        if (!known) pn_pl022_event(1, 0, 0, (pn_ssp.cr0 & 15u) + 1u);
        /* Explicit unmodeled sink token, never a panel response or identity. */
        return value;
    }
    case 0x0c: return pn_pl022_status();
    case 0x10: return pn_ssp.cpsr;
    case 0x14: return pn_ssp.imsc;
    case 0x18: return pn_pl022_raw_interrupts();
    case 0x1c: return pn_pl022_raw_interrupts() & pn_ssp.imsc;
    case 0x24: return pn_ssp.dmacr;
    default: pn_ssp_fail("unsupported-register-read", addr, 0, 4, 0); return 0;
    }
}
void spi_cx_write(uint32_t addr, uint32_t value) {
    pn_ssp_access(addr, value, 1);
    switch (addr - 0x90040000u) {
    case 0x00:
        if ((pn_ssp.cr1 & 2u) && (value & 0xffffu) != pn_ssp.cr0)
            pn_ssp_fail("format-change-while-enabled", addr, value, 4, 1);
        pn_ssp.cr0 = value & 0xffffu; pn_ssp.written_mask |= 1; break;
    case 0x04: {
        const uint32_t next = value & 15u;
        if ((pn_ssp.cr1 & 2u) && ((next ^ pn_ssp.cr1) & 4u))
            pn_ssp_fail("master-slave-change-while-enabled", addr, value, 4, 1);
        pn_pl022_state proposed = pn_ssp; proposed.cr1 = next;
        if ((next & 2u) && !pn_ssp_configuration_valid(&proposed))
            pn_ssp_fail("unsupported-or-invalid-frame-configuration", addr, value, 4, 1);
        const bool enabling = !(pn_ssp.cr1 & 2u) && (next & 2u);
        pn_ssp.cr1 = next; pn_ssp.written_mask |= 2;
        pn_ssp_external_paths(addr, value, 1);
        if (enabling) pn_ssp_advance(addr, value);
        return;
    }
    case 0x08:
        if (pn_ssp.tx_count == 8) pn_ssp_fail("tx-fifo-full-write", addr, value, 4, 1);
        pn_ssp.tx[(pn_ssp.tx_head + pn_ssp.tx_count) & 7] = value & 0xffffu;
        ++pn_ssp.tx_count;
        pn_ssp_advance(addr, value); break;
    case 0x10:
        if ((pn_ssp.cr1 & 2u) && (value & 0xfeu) != pn_ssp.cpsr)
            pn_ssp_fail("prescaler-change-while-enabled", addr, value, 4, 1);
        pn_ssp.cpsr = value & 0xfeu; pn_ssp.written_mask |= 4; break;
    case 0x14: pn_ssp.imsc = value & 15u; pn_ssp.written_mask |= 8; break;
    case 0x20: if (value & 1u) pn_ssp.overrun = 0; break;
    case 0x24: pn_ssp.dmacr = value & 3u; pn_ssp.written_mask |= 16; break;
    case 0x0c: case 0x18: case 0x1c: break; /* Architecturally read-only. */
    default: pn_ssp_fail("unsupported-register-write", addr, value, 4, 1); return;
    }
    pn_ssp_external_paths(addr, value, 1);
}
static uint32_t pn_ssp_get_le(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void pn_ssp_put_le(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = value >> (8 * i);
}
bool pn_pl022_suspend(emu_snapshot *snapshot) {
    uint32_t w[64] = {0x53534e50u, 1, 256, pn_ssp.known, pn_ssp.origin,
        pn_ssp.asic_known, pn_ssp.asic_origin, pn_ssp.asic_power, pn_ssp.written_mask,
        pn_ssp.cr0, pn_ssp.cr1, pn_ssp.cpsr, pn_ssp.imsc, pn_ssp.dmacr,
        pn_ssp.overrun, 0, pn_ssp.tx_head, pn_ssp.tx_count, pn_ssp.rx_head,
        pn_ssp.rx_count, pn_ssp.rx_known, 0};
    for (unsigned i = 0; i < 8; ++i) { w[22 + i] = pn_ssp.tx[i]; w[30 + i] = pn_ssp.rx[i]; }
    uint8_t data[256];
    for (unsigned i = 0; i < 64; ++i) pn_ssp_put_le(data + 4 * i, w[i]);
    return snapshot_write(snapshot, data, sizeof data);
}
bool pn_pl022_resume(const emu_snapshot *snapshot) {
    if (snapshot->header.version == 3 || snapshot->header.version == 0x504e0001u ||
        snapshot->header.version == 0x504e0002u || snapshot->header.version == 0x504e0003u) {
        /* memory_resume's internal reset is not evidence of old captured state. */
        memset(&pn_ssp, 0, sizeof pn_ssp);
        return true;
    }
    if (snapshot->header.version != PN_PL022_SNAPSHOT_VER &&
        snapshot->header.version != PN_PWM_SNAPSHOT_VER) return false;
    uint8_t data[256]; uint32_t w[64];
    if (!snapshot_read(snapshot, data, sizeof data)) return false;
    for (unsigned i = 0; i < 64; ++i) w[i] = pn_ssp_get_le(data + 4 * i);
    if (w[0] != 0x53534e50u || w[1] != 1 || w[2] != 256 || w[3] > 1 || w[4] > 1 ||
        w[5] > 1 || w[6] > 2 || (w[7] & ~0x800u) || (w[8] & ~31u) ||
        w[9] > 0xffffu || w[10] > 15 || w[11] > 254 || (w[11] & 1u) ||
        w[12] > 15 || w[13] > 3 || w[14] > 1 || w[15] ||
        w[16] > 7 || w[17] > 8 || w[18] > 7 || w[19] > 8 || w[20] > 255 || w[21]) return false;
    for (unsigned i = 38; i < 64; ++i) if (w[i]) return false;
    if ((!w[3] && w[4]) || (w[3] && (!w[4] || !w[5])) ||
        (!w[5] && (w[6] || w[7])) || (w[5] && !w[6]) ||
        (!w[17] && w[16]) || (!w[19] && w[18])) return false;
    uint32_t tx_active = 0, rx_active = 0;
    for (unsigned i = 0; i < w[17]; ++i) tx_active |= 1u << ((w[16] + i) & 7);
    for (unsigned i = 0; i < w[19]; ++i) rx_active |= 1u << ((w[18] + i) & 7);
    if (w[20] & ~rx_active) return false;
    for (unsigned i = 0; i < 8; ++i) {
        if (w[22 + i] > 0xffffu || w[30 + i] > 0xffffu ||
            (!(tx_active & (1u << i)) && w[22 + i]) ||
            (!(rx_active & (1u << i)) && w[30 + i]) ||
            (!(w[20] & (1u << i)) && w[30 + i])) return false;
    }
    if (!w[3]) {
        for (unsigned i = 8; i < 38; ++i) if (w[i]) return false;
    }
    pn_pl022_state next = {0};
    next.known=w[3]; next.origin=w[4]; next.asic_known=w[5]; next.asic_origin=w[6];
    next.asic_power=w[7]; next.written_mask=w[8]; next.cr0=w[9]; next.cr1=w[10];
    next.cpsr=w[11]; next.imsc=w[12]; next.dmacr=w[13]; next.overrun=w[14];
    next.tx_head=w[16]; next.tx_count=w[17]; next.rx_head=w[18]; next.rx_count=w[19]; next.rx_known=w[20];
    for (unsigned i=0;i<8;++i) { next.tx[i]=w[22+i]; next.rx[i]=w[30+i]; }
    if ((next.cr1 & 2u) && !pn_ssp_configuration_valid(&next)) return false;
    pn_ssp = next;
    return true;
}


/* 90060000 */
static watchdog_state watchdog;

static void watchdog_reload() {
    if (watchdog.control & 1) {
        if (watchdog.load == 0)
            error("Watchdog period set to 0");
        event_set(SCHED_WATCHDOG, watchdog.load);
    }
}
static void watchdog_event(int index) {
    (void) index;

    if (watchdog.control >> 1 & watchdog.interrupt) {
        warn("Resetting due to watchdog timeout");
        cpu_events |= EVENT_RESET;
    } else {
        watchdog.interrupt = 1;
        int_set(INT_WATCHDOG, 1);
        event_repeat(SCHED_WATCHDOG, watchdog.load);
    }
}
void watchdog_reset() {
    memset(&watchdog, 0, sizeof watchdog);
    watchdog.load = 0xFFFFFFFF;
    watchdog.value = 0xFFFFFFFF;
    sched.items[SCHED_WATCHDOG].clock = CLOCK_APB;
    sched.items[SCHED_WATCHDOG].second = -1;
    sched.items[SCHED_WATCHDOG].proc = watchdog_event;
}
uint32_t watchdog_read(uint32_t addr) {
    switch (addr & 0xFFF) {
        case 0x000: return watchdog.load;
        case 0x004:
            if (watchdog.control & 1)
                return event_ticks_remaining(SCHED_WATCHDOG);
            return watchdog.value;
        case 0x008: return watchdog.control;
        case 0x010: return watchdog.interrupt;
        case 0x014: return watchdog.control & watchdog.interrupt;
        case 0xC00: return watchdog.locked;
        default:
            return bad_read_word(addr);
    }
}
void watchdog_write(uint32_t addr, uint32_t value) {
    switch (addr & 0xFFF) {
        case 0x000:
            if (!watchdog.locked) {
                watchdog.load = value;
                watchdog_reload();
            }
            return;
        case 0x008:
            if (!watchdog.locked) {
                uint8_t prev = watchdog.control;
                watchdog.control = value & 3;
                if (~prev & value & 1) {
                    watchdog_reload();
                } else if (prev & ~value & 1) {
                    watchdog.value = event_ticks_remaining(SCHED_WATCHDOG);
                    event_clear(SCHED_WATCHDOG);
                }
                int_set(INT_WATCHDOG, watchdog.control & watchdog.interrupt);
            }
            return;
        case 0x00C:
            if (!watchdog.locked) {
                watchdog.interrupt = 0;
                watchdog_reload();
                int_set(INT_WATCHDOG, 0);
            }
            return;
        case 0xC00:
            watchdog.locked = (value != 0x1ACCE551);
            return;
    }
    bad_write_word(addr, value);
}

/* 90080000: also an FTSSP010 */
uint32_t unknown_9008_read(uint32_t addr) {
    switch (addr & 0xFFFF) {
        case 0x00: return 0;
        case 0x08: return 0;
        case 0x10: return 0;
        case 0x1C: return 0;
        case 0x60: return 0;
        case 0x64: return 0;
    }
    return bad_read_word(addr);
}

void unknown_9008_write(uint32_t addr, uint32_t value) {
    switch (addr & 0xFFFF) {
        case 0x00: return;
        case 0x08: return;
        case 0x0C: return;
        case 0x10: return;
        case 0x14: return;
        case 0x18: return;
        case 0x1C: return;
    }
    bad_write_word(addr, value);
}

/* 90090000 */
struct rtc_state rtc;
extern uint32_t pn_rtc_seconds(void);

void rtc_reset() {
    rtc.offset = 0;
}

uint32_t rtc_read(uint32_t addr) {
    switch (addr & 0xFFFF) {
        case 0x00: return pn_rtc_seconds() - rtc.offset;
        case 0x14: return 0;
        case 0xFE0: return 0x31;
        case 0xFE4: return 0x10;
        case 0xFE8: return 0x04;
        case 0xFEC: return 0x00;
    }
    return bad_read_word(addr);
}
void rtc_write(uint32_t addr, uint32_t value) {
    switch (addr & 0xFFFF) {
        case 0x04: return;
        case 0x08: rtc.offset = pn_rtc_seconds() - value; return;
        case 0x0C: return;
        case 0x10: return;
        case 0x1C: return;
    }
    bad_write_word(addr, value);
}

/* 900A0000 */
uint32_t misc_read(uint32_t addr) {
    struct timerpair *tp = &timer.pairs[((addr - 0x10) >> 3) & 3];
    static const struct { uint32_t hi, lo; } idreg[4] = {
    { 0x00000000, 0x00000000 },
    { 0x04000001, 0x00010105 },
    { 0x88000001, 0x00010107 },
    { 0x8C000000, 0x00000002 },
};
    switch (addr & 0x0FFF) {
        case 0x00: {
            if(emulate_cx2)
                return 0x202;
            else if(emulate_cx)
                return pn_cm_identity_asic(pn_cm_identity_profile);

            return 0x01000010;
        }
        case 0x04: return pn_pl022_asic_read(addr);
        case 0x0C: return 0;
        case 0x10: case 0x18: case 0x20:
            if (emulate_cx) break;
            return tp->int_status;
        case 0x14: case 0x1C: case 0x24:
            if (emulate_cx) break;
            return tp->int_mask;
            /* Registers 28 and 2C give a 64-bit number (28 is low, 2C is high),
         * which comprises 56 data bits and 8 parity checking bits:
         *    Bit 0 is a parity check of all data bits
         *    Bits 1, 2, 4, 8, 16, and 32 are parity checks of the data bits whose
         *       positions, expressed in binary, have that respective bit set.
         *    Bit 63 is a parity check of bits 1, 2, 4, 8, 16, and 32.
         * With this system, any single-bit error can be detected and corrected.
         * (But why would that happen?! I have no idea.)
         *
         * Anyway, bits 58-62 are the "ASIC user flags", a byte which must
         * match the 80E0 field in an OS image. 01 = CAS, 00 = non-CAS. */
        case 0x28: return idreg[asic_user_flags].lo;
        case 0x2C: return asic_user_flags==3 ? pn_cm_identity_user_hi(pn_cm_identity_profile) : idreg[asic_user_flags].hi;
    }
    return bad_read_word(addr);
}
void misc_write(uint32_t addr, uint32_t value) {
    struct timerpair *tp = &timer.pairs[(addr - 0x10) >> 3 & 3];
    switch (addr & 0x0FFF) {
        case 0x04: pn_pl022_asic_write(addr, value); return;
        case 0x08: cpu_events |= EVENT_RESET; return;
        case 0x10: case 0x18: case 0x20:
            if (emulate_cx) break;
            tp->int_status &= ~value;
            timer_int_check(tp);
            return;
        case 0x14: case 0x1C: case 0x24:
            if (emulate_cx) break;
            tp->int_mask = value & 0x3F;
            timer_int_check(tp);
            return;
        case 0xF04: return;
    }
    bad_write_word(addr, value);
}

/* 900B0000 */
struct pmu_state pmu;

/* phoeNirvana validation profile: zero-delay functional power handshake.
 * Only the real PMU register state determines ready. No status is injected. */
bool pn_usb_pmu_applies(void) { return emulate_cx && !emulate_cx2; }
uint32_t pn_usb_pmu_ready_mask(void) { return (~pmu.disable2) & 0xcu; }
uint32_t pn_usb_pmu_missing(unsigned controller) {
    if (!pn_usb_pmu_applies()) return 0;
    if (controller > 1) return 7;
    return ((pmu.disable2 & (4u << controller)) ? 1u : 0u)
         | ((pmu.disable2 & (0x400u << controller)) ? 2u : 0u)
         | ((pmu.disable & (0x20u << controller)) ? 4u : 0u);
}


void pmu_reset(void) {
    memset(&pmu, 0, sizeof pmu);
    // No idea what the clock speeds should actually be on reset,
    // but we have to set them to something
    pmu.clocks = pmu.clocks_load = emulate_cx ? 0x0F1002 : 0x141002;
    sched.clock_rates[CLOCK_CPU] = 90000000;
    sched.clock_rates[CLOCK_AHB] = 45000000;
    sched.clock_rates[CLOCK_APB] = 22500000;
}
uint32_t pmu_read(uint32_t addr) {
    switch (addr & 0x003F) {
        case 0x00: return pmu.clocks_load;
        case 0x04: return pmu.wake_mask;
        case 0x08: return 0x2000;
        case 0x0C: return 0;
        case 0x14: return 0;
        case 0x18: return pmu.disable;
        case 0x20: return pmu.disable2;
        case 0x24: return pmu.clocks;
            /* Bit 4 clear when ON key pressed */
        case 0x28: return (pn_usb_pmu_applies() ? (0x110u | pn_usb_pmu_ready_mask()) : 0x114u)
                          & ~(keypad.key_map[0] >> 5 & 0x10);
    }
    return bad_read_word(addr);
}
void pmu_write(uint32_t addr, uint32_t value) {
    switch (addr & 0x003F) {
        case 0x00: pmu.clocks_load = value; return;
        case 0x04: pmu.wake_mask = value & 0x1FFFFFF; return;
        case 0x08: return;
        case 0x0C:
            if (value & 4) {
                uint32_t clocks = pmu.clocks_load;
                uint32_t base;
                uint32_t cpudiv = (clocks & 0xFE) ? (clocks & 0xFE) : 2;
                uint32_t ahbdiv = (clocks >> 12 & 7) + 1;
                if (!emulate_cx) {
                    if (clocks & 0x100)
                        base = 27000000;
                    else
                        base = 300000000 - 6000000 * (clocks >> 16 & 0x1F);
                } else {
                    if (clocks & 0x100) {
                        base = 48000000;
                        cpudiv = 1 << (clocks >> 30);
                        ahbdiv = 2;
                    } else {
                        base = 6000000 * (clocks >> 15 & 0x3F);
                        if (base == 0) error("invalid clock speed");
                    }
                }
                uint32_t new_rates[3];
                new_rates[CLOCK_CPU] = base / cpudiv;
                new_rates[CLOCK_AHB] = new_rates[CLOCK_CPU] / ahbdiv;
                new_rates[CLOCK_APB] = new_rates[CLOCK_AHB] / 2;
                sched_set_clocks(3, new_rates);
                //warn("Changed clock speeds: %u %u %u", new_rates[0], new_rates[1], new_rates[2]);
                pmu.clocks = clocks;
                int_set(INT_POWER, 1); // CX boot1 expects an interrupt
            }
            return;
        case 0x10: pmu.on_irq_enabled = value; return;
        case 0x14: int_set(INT_POWER, 0); return;
        case 0x18: pmu.disable = value; return;
        case 0x20: pmu.disable2 = value; return;
    }
    bad_write_word(addr, value);
}

/* 90010000, 900C0000(?), 900D0000 */
static timer_cx_state timer_cx;
const timer_cx_state *pn_observe_cx_timers(void) { return &timer_cx; }
static void timer_cx_event(int index);

void timer_cx_int_check(int which) {
    int_set(INT_TIMER0+which, (timer_cx.timer[which][0].interrupt & timer_cx.timer[which][0].control >> 5)
            | (timer_cx.timer[which][1].interrupt & timer_cx.timer[which][1].control >> 5));
}
uint32_t timer_cx_read(uint32_t addr) {
    cycle_count_delta += 1000; // avoid slowdown with polling loops
    int which = (addr >> 16) % 5;
    struct cx_timer *t = &timer_cx.timer[which][addr >> 5 & 1];
    switch (addr & 0xFFFF) {
        case 0x0000: case 0x0020: return t->load;
        case 0x0004: case 0x0024: return t->value;
        case 0x0008: case 0x0028: return t->control;
        case 0x0010: case 0x0030: return t->interrupt;
        case 0x0014: case 0x0034: return t->interrupt & t->control >> 5;
        case 0x0018: case 0x0038: return t->load;
        case 0x001C: case 0x003C: return 0; //?
        // The OS reads from 0x80 and writes it into 0x30 ???
        case 0x0080: return 0;
        case 0x0FE0: return 0x04;
        case 0x0FE4: return 0x18;
        case 0x0FE8: return 0x14;
        case 0x0FEC: return 0x00;
        case 0x0FF0: return 0x0D;
        case 0x0FF4: return 0xF0;
        case 0x0FF8: return 0x05;
        case 0x0FFC: return 0xB1;
    }
    return bad_read_word(addr);
}
void timer_cx_write(uint32_t addr, uint32_t value) {
    int which = (addr >> 16) % 5;
    struct cx_timer *t = &timer_cx.timer[which][addr >> 5 & 1];
    switch (addr & 0xFFFF) {
        case 0x0000: case 0x0020: t->reload = 1; /* fallthrough */
        case 0x0018: case 0x0038: t->load = value; return;
        case 0x0004: case 0x0024: return;
        case 0x0008: case 0x0028:
            t->control = value;
            if(which == 0 && (value & 0x80))
                error("Fast timer not implemented");
            timer_cx_int_check(which);
        return;
        case 0x000C: case 0x002C: t->interrupt = 0; timer_cx_int_check(which); return;

        case 0x0080: return; // ???
    }
    bad_write_word(addr, value);
}
void timer_cx_advance(int which) {
    int i;
    for (i = 0; i < 2; i++) {
        struct cx_timer *t = &timer_cx.timer[which][i];
        t->prescale++;
        if (!(t->control & 0x80))
            continue;
        uint32_t oldvalue = (t->control & 2) ? t->value : t->value & 0xFFFF;
        uint32_t value = oldvalue;
        if (t->reload) {
            t->reload = 0;
            value = t->load;
        } else if (!(t->prescale & ((1 << (t->control & 0xC)) - 1))) {
            if (value == 0) {
                if (!(t->control & 1)) {
                    value--;
                    if (t->control & 0x40)
                        value = t->load;
                }
            } else {
                value--;
            }
        }
        t->value = (t->control & 2) ? value : (t->value & 0xFFFF0000) | (value & 0xFFFF);
        if (oldvalue != 0 && value == 0) {
            t->interrupt = 1;
            timer_cx_int_check(which);
        }
    }
}
static void timer_cx_event(int index) {
    // TODO: should use seperate schedule item for each timer,
    //       only fired on significant events
    event_repeat(index, 1);
    // fast timer not implemented here...
    timer_cx_advance(1);
    timer_cx_advance(2);
}
void timer_cx_reset() {
    memset(timer_cx.timer, 0, sizeof(timer_cx.timer));
    int which, i;
    for (which = 0; which < 3; which++) {
        for (i = 0; i < 2; i++) {
            timer_cx.timer[which][i].value = 0xFFFFFFFF;
            timer_cx.timer[which][i].control = 0x20;
        }
    }
    sched.items[SCHED_TIMERS].clock = CLOCK_32K;
    sched.items[SCHED_TIMERS].proc = timer_cx_event;
}

/* 900F0000 */
hdq1w_state hdq1w;
/* Register transport validation only: no physical PWM/electrical claim. */
static pn_pwm_state pn_pwm;
static bool pn_pwm_applies(void) { return emulate_cx && !emulate_cx2; }
const pn_pwm_state *pn_pwm_observe(void) { return &pn_pwm; }
void pn_pwm_reset(void) {
    memset(&pn_pwm, 0, sizeof pn_pwm);
    if (pn_pwm_applies()) {
        pn_pwm.known = 1;
        pn_pwm.origin = 1; /* Inherited model-reset zero, NOT an actual write. */
    }
}
void pn_pwm_apb_guard(uint32_t addr, uint32_t width, int writing) {
    if (!pn_pwm_applies() || (addr & ~3u) != 0x900f0020u) return;
    if (width != 4 || addr != 0x900f0020u)
        pn_pwm_fault("unsupported-pwm-width-or-alignment", addr, width, writing);
}
uint32_t pn_pwm_read(uint32_t addr) {
    if (!pn_pwm_applies()) return hdq1w.lcd_contrast;
    if (addr != 0x900f0020u) {
        pn_pwm_fault("unsupported-pwm-address-alias", addr, 4, 0);
        return 0;
    }
    if (!pn_pwm.known) {
        pn_pwm_fault("unknown-fullword-state-from-legacy-snapshot", addr, 4, 0);
        return 0;
    }
    pn_pwm_event(0, pn_pwm.value, pn_pwm.origin);
    return pn_pwm.value;
}
void pn_pwm_write(uint32_t addr, uint32_t value) {
    if (pn_pwm_applies()) {
        if (addr != 0x900f0020u) {
            pn_pwm_fault("unsupported-pwm-address-alias", addr, 4, 1);
            return;
        }
        pn_pwm.value = value;
        pn_pwm.known = 1;
        pn_pwm.origin = 2; /* Full word from the actual CPU MMIO handler. */
        pn_pwm_event(1, value, 2);
    }
    /* Preserve old layouts/other consumers without narrowing the new value. */
    hdq1w.lcd_contrast = value & 255u;
}
static uint32_t pn_pwm_get_le(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void pn_pwm_put_le(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = value >> (i * 8);
}
bool pn_pwm_suspend(emu_snapshot *snapshot) {
    if (pn_pwm.known && (pn_pwm.value & 255u) != hdq1w.lcd_contrast) return false;
    const uint32_t words[8] = {0x57504e50u, 1, 32, pn_pwm.known,
                              pn_pwm.origin, pn_pwm.value, 0, 0};
    uint8_t data[32];
    for (unsigned i = 0; i < 8; ++i) pn_pwm_put_le(data + i * 4, words[i]);
    return snapshot_write(snapshot, data, sizeof data);
}
bool pn_pwm_resume(const emu_snapshot *snapshot) {
    if (snapshot->header.version == 3 || snapshot->header.version == 0x504e0001u ||
        snapshot->header.version == 0x504e0002u || snapshot->header.version == 0x504e0003u ||
        snapshot->header.version == 0x504e0004u) {
        /* Internal memory_resume reset cannot reconstruct lost high bits. */
        memset(&pn_pwm, 0, sizeof pn_pwm);
        return true;
    }
    if (snapshot->header.version != PN_PWM_SNAPSHOT_VER) return false;
    uint8_t data[32]; uint32_t words[8];
    if (!snapshot_read(snapshot, data, sizeof data)) return false;
    for (unsigned i = 0; i < 8; ++i) words[i] = pn_pwm_get_le(data + i * 4);
    if (words[0] != 0x57504e50u || words[1] != 1 || words[2] != 32 ||
        words[3] > 1 || words[4] > 2 || words[6] || words[7] ||
        (!words[3] && (words[4] || words[5])) ||
        (words[3] && !words[4]) || (words[4] == 1 && words[5]) ||
        (words[3] && (words[5] & 255u) != hdq1w.lcd_contrast)) return false;
    const pn_pwm_state next = {words[5], words[3], words[4]};
    pn_pwm = next;
    return true;
}


void hdq1w_reset() {
    hdq1w.lcd_contrast = 0;
    pn_pwm_reset();
}
uint32_t hdq1w_read(uint32_t addr) {
    switch (addr & 0xFFFF) {
        case 0x08: return 0;
        case 0x0C: return 0;
        case 0x10: return 0;
        case 0x14: return 0;
        case 0x20: return pn_pwm_read(addr);
    }
    return bad_read_word(addr);
}
void hdq1w_write(uint32_t addr, uint32_t value) {
    switch (addr & 0xFFFF) {
        case 0x04: return;
        case 0x0C: return;
        case 0x14: return;
        case 0x20: pn_pwm_write(addr, value); return;
    }
    bad_write_word(addr, value);
}

/* 90110000: LED */
static led_state led;
static pn_cx_led_state cx_led;

const pn_cx_led_state *pn_observe_cx_led(void) { return &cx_led; }

bool pn_cx_led_suspend(emu_snapshot *snapshot) {
    return pn_cm_identity_profile != PN_CX_IDENTITY ||
           snapshot_write(snapshot, &cx_led, sizeof(cx_led));
}

bool pn_cx_led_resume(const emu_snapshot *snapshot, bool extended) {
    memset(&cx_led, 0, sizeof(cx_led));
    return !extended || (pn_cm_identity_profile == PN_CX_IDENTITY &&
                           snapshot_read(snapshot, &cx_led, sizeof(cx_led)) &&
                           cx_led.enabled <= 1u);
}

void led_reset() {
    memset(&led, 0, sizeof(led));
    memset(&cx_led, 0, sizeof(cx_led));
}

uint32_t led_read_word(uint32_t addr) {
    uint32_t offset = addr & 0xFFFF;
    if (pn_cm_identity_profile == PN_CX_IDENTITY) {
        if (offset == 0x008) return cx_led.command;
        if (offset == 0xC00) return !cx_led.enabled;
    }
    if(offset == 0)
        return 0;
    else if(offset >= 0xB00 && offset - 0xB00 < sizeof(led.regs))
        return led.regs[(offset - 0xB00) >> 2];

    return bad_read_word(addr);
}
void led_write_word(uint32_t addr, uint32_t value) {
    uint32_t offset = addr & 0xFFFF;
    if (pn_cm_identity_profile == PN_CX_IDENTITY) {
        /* Legacy CX uses a write window around each LED output command.
         * Closing the window retains the last command, including zero. */
        if (offset == 0xC00) {
            cx_led.enabled = value == 0x1ACCE551u;
            return;
        }
        if (offset == 0x008) {
            if (cx_led.enabled) cx_led.command = value;
            return;
        }
    }
    if(offset == 0)
        return;
    else if(offset >= 0xB00 && offset - 0xB00 < sizeof(led.regs)) {
        led.regs[(offset - 0xB00) >> 2] = value;
        return;
    }

    bad_write_word(addr, value);
}

/* A9000000: SPI */
uint32_t spi_read_word(uint32_t addr) {
    switch (addr - 0xA9000000) {
        case 0x0C: return 0;
        case 0x10: return 1;
        case 0x14: return 0;
        case 0x18: return -1;
        case 0x1C: return -1;
        case 0x20: return 0;
    }
    return bad_read_word(addr);
}
void spi_write_word(uint32_t addr, uint32_t value) {
    switch (addr - 0xA9000000) {
        case 0x08: return;
        case 0x0C: return;
        case 0x14: return;
        case 0x18: return;
        case 0x1C: return;
        case 0x20: return;
    }
    bad_write_word(addr, value);
}

/* AC000000: SDIO */
uint8_t sdio_read_byte(uint32_t addr) {
    switch (addr & 0x3FFFFFF) {
        case 0x29: return -1;
    }
    return bad_read_byte(addr);
}
uint16_t sdio_read_half(uint32_t addr) {
    switch (addr & 0x3FFFFFF) {
        case 0x10: return -1;
        case 0x12: return -1;
        case 0x14: return -1;
        case 0x16: return -1;
        case 0x18: return -1;
        case 0x1A: return -1;
        case 0x1C: return -1;
        case 0x1E: return -1;
        case 0x2C: return -1;
        case 0x30: return -1;
    }
    return bad_read_half(addr);
}
uint32_t sdio_read_word(uint32_t addr) {
    switch (addr & 0x3FFFFFF) {
        case 0x20: return -1;
    }
    return bad_read_word(addr);
}
void sdio_write_byte(uint32_t addr, uint8_t value) {
    switch (addr & 0x3FFFFFF) {
        case 0x29: return;
        case 0x2E: return;
        case 0x2F: return;
    }
    bad_write_byte(addr, value);
}
void sdio_write_half(uint32_t addr, uint16_t value) {
    switch (addr & 0x3FFFFFF) {
        case 0x04: return;
        case 0x0C: return;
        case 0x0E: return;
        case 0x2C: return;
        case 0x30: return;
        case 0x32: return;
        case 0x34: return;
        case 0x36: return;
    }
    bad_write_half(addr, value);
}
void sdio_write_word(uint32_t addr, uint32_t value) {
    switch (addr & 0x3FFFFFF) {
        case 0x00: return;
        case 0x08: return;
        case 0x20: return;
    }
    bad_write_word(addr, value);
}

/* B8000000 */
uint32_t sramctl_read_word(uint32_t addr) {
    switch (addr - 0xB8001000) {
        case 0xFE0: return 0x52;
        case 0xFE4: return 0x13;
        case 0xFE8: return 0x34;
        case 0xFEC: return 0x00;
    }
    return bad_read_word(addr);
}
void sramctl_write_word(uint32_t addr, uint32_t value) {
    switch (addr - 0xB8001000) {
        case 0x010: return;
        case 0x014: return;
        case 0x018: return;
    }
    bad_write_word(addr, value);
    return;
}

/* C4000000: ADC (Analog-to-Digital Converter) */
static adc_state adc;

static uint16_t adc_read_channel(int n) {
    if (pmu.disable2 & 0x10)
        return 0x3FF;

    // Scale for channels 1-2:   155 units = 1 volt
    // Scale for other channels: 310 units = 1 volt
    if (n == 3) {
        // A value from 0 to 20 indicates normal TI-Nspire keypad.
        // A value from 21 to 42 indicates TI-84+ keypad.
        // A value around 73 indicates a TI-Nspire with touchpad
        return 73;
    } else {
        return 930;
    }
}
void adc_reset() {
    memset(&adc, 0, sizeof adc);
}
uint32_t adc_read_word(uint32_t addr) {
    int n;
    if (!(addr & 0x100)) {
        switch (addr & 0xFF) {
            case 0x00: return adc.int_status & adc.int_mask;
            case 0x04: return adc.int_status;
            case 0x08: return adc.int_mask;
        }
    } else if ((n = addr >> 5 & 7) < 7) {
        struct adc_channel *c = &adc.channel[n];
        switch (addr & 0x1F) {
            case 0x00: return 0;
            case 0x04: return c->unknown;
            case 0x08: return c->count;
            case 0x0C: return c->address;
            case 0x10: return c->value;
            case 0x14: return c->speed;
        }
    }
    return bad_read_word(addr);
}
void adc_write_word(uint32_t addr, uint32_t value) {
    int n;
    if (!(addr & 0x100)) {
        switch (addr & 0xFF) {
            case 0x04: // Interrupt acknowledge
                adc.int_status &= ~value;
                int_set(INT_ADC, adc.int_status & adc.int_mask);
                return;
            case 0x08: // Interrupt enable
                adc.int_mask = value & 0xFFFFFFF;
                int_set(INT_ADC, adc.int_status & adc.int_mask);
                return;
            case 0x0C:
            case 0x10:
            case 0x14:
                return;
        }
    } else if ((n = addr >> 5 & 7) < 7) {
        struct adc_channel *c = &adc.channel[n];
        switch (addr & 0x1F) {
            case 0x00: // Command register - write 1 to measure voltage and store to +10
                // Other commands do exist, including some
                // that write to memory; not implemented yet.
                c->value = adc_read_channel(n);
                adc.int_status |= 3 << (4 * n);
                int_set(INT_ADC, adc.int_status & adc.int_mask);
                return;
            case 0x04: c->unknown = value & 0xFFFFFFF; return;
            case 0x08: c->count = value & 0x1FFFFFF; return;
            case 0x0C: c->address = value & ~3; return;
            case 0x14: c->speed = value & 0x3FF; return;
        }
    }
    bad_write_word(addr, value);
    return;
}

// Not really implemented
uint32_t adc_cx2_read_word(uint32_t addr)
{
    (void) addr;
    return 0x6969;
}

void adc_cx2_write_word(uint32_t addr, uint32_t value)
{
    (void) addr;
    (void) value;
    // It expects an IRQ on writing something
    int_set(INT_ADC, 1);
}

bool misc_suspend(emu_snapshot *snapshot)
{
    return snapshot_write(snapshot, &memctl_cx, sizeof(memctl_cx))
            && snapshot_write(snapshot, &gpio, sizeof(gpio))
            && snapshot_write(snapshot, &timer, sizeof(timer))
            && snapshot_write(snapshot, &fastboot, sizeof(fastboot))
            && snapshot_write(snapshot, &watchdog, sizeof(watchdog))
            && snapshot_write(snapshot, &rtc, sizeof(rtc))
            && snapshot_write(snapshot, &pmu, sizeof(pmu))
            && snapshot_write(snapshot, &timer_cx, sizeof(timer_cx))
            && snapshot_write(snapshot, &hdq1w, sizeof(hdq1w))
            && snapshot_write(snapshot, &led, sizeof(led))
            && snapshot_write(snapshot, &adc, sizeof(adc));
}

bool misc_resume(const emu_snapshot *snapshot)
{
    return snapshot_read(snapshot, &memctl_cx, sizeof(memctl_cx))
            && snapshot_read(snapshot, &gpio, sizeof(gpio))
            && snapshot_read(snapshot, &timer, sizeof(timer))
            && snapshot_read(snapshot, &fastboot, sizeof(fastboot))
            && snapshot_read(snapshot, &watchdog, sizeof(watchdog))
            && snapshot_read(snapshot, &rtc, sizeof(rtc))
            && snapshot_read(snapshot, &pmu, sizeof(pmu))
            && snapshot_read(snapshot, &timer_cx, sizeof(timer_cx))
            && snapshot_read(snapshot, &hdq1w, sizeof(hdq1w))
            && snapshot_read(snapshot, &led, sizeof(led))
            && snapshot_read(snapshot, &adc, sizeof(adc));
}
