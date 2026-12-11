/* Host component fixture. The candidate usb.c and unchanged interrupt.c,
 * misc.c are compiled separately. No guest interpreter, NAND or firmware. */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "core-usb-pmu-pl022-v2/emu.h"
#include "core-usb-pmu-pl022-v2/cpu.h"
#include "core-usb-pmu-pl022-v2/interrupt.h"
#include "core-usb-pmu-pl022-v2/misc.h"
#include "core-usb-pmu-pl022-v2/schedule.h"
#include "core-usb-pmu-pl022-v2/usb.h"
extern const timer_cx_state *pn_observe_cx_timers(void);
extern void timer_cx_advance(int which);

uint32_t product = 0x110, cpu_events;
int cycle_count_delta;
arm_state arm;
sched_state sched;
static unsigned resets, int_checks, tests;
static unsigned char snapshot_bytes[40];
static void impossible(void) { assert(!"out-of-scope host fixture operation"); abort(); }
void cpu_int_check(void) { ++int_checks; }
void usblink_reset(void) { ++resets; }
void usblink_receive(int ep, uint8_t *p, uint32_t n) { (void)ep; (void)p; (void)n; impossible(); }
void usblink_complete_send(int ep) { (void)ep; impossible(); }
void pn_usb_packet(int d, int ep, const void *p, uint32_t n) { (void)d; (void)ep; (void)p; (void)n; impossible(); }
void *phys_mem_ptr(uint32_t a, uint32_t n) { (void)a; (void)n; impossible(); return NULL; }
void error(const char *format, ...) { (void)format; impossible(); abort(); }
void bad_write_word(uint32_t a, uint32_t v) { (void)a; (void)v; impossible(); }
uint32_t bad_read_word(uint32_t a) { (void)a; impossible(); return 0; }
void event_repeat(int i, uint32_t n) { (void)i; (void)n; impossible(); }
void pn_usb_pmu_fault(uint32_t a, uint32_t v, uint32_t w, int wr, uint32_t m) {
    (void)a; (void)v; (void)w; (void)wr; (void)m; impossible();
}
void pn_usb_pmu_unmodeled_mode_read(uint32_t a, uint32_t m) { (void)a; (void)m; impossible(); }
bool snapshot_write(emu_snapshot *s, const void *p, int n) {
    (void)s; assert(n == 40); memcpy(snapshot_bytes, p, n); return true;
}
bool snapshot_read(const emu_snapshot *s, void *p, int n) {
    (void)s; assert(n == 40); memcpy(p, snapshot_bytes, n); return true;
}

static void base(uint32_t enable) {
    product = 0x110;
    memset(&arm, 0x5a, sizeof arm);
    arm.interrupts = 0;
    memset(&usb, 0, sizeof usb);
    memset(&pmu, 0, sizeof pmu);
    int_reset();
    usb_reset();
    usb_write_word(0xb00001a8, 2);
    usb_write_word(0xb00001a4, enable | 0x20);
    int_cx_write_word(0xdc000010, 1u << INT_USB);
    /* The endpoint state may remain primed while the host is quiescent. */
    usb.epsr = 0x00010003;
    usb.epcomplete = 0x00020002;
    usb.deviceaddr = 0x02000000;
    usb.eplistaddr = 0x11f00000;
    usb.usbcmd = 0x80001;
    int_checks = resets = 0;
}
static void no_other_writes(usb_state before, arm_state before_arm) {
    before.otgsc = usb.otgsc;
    before_arm.interrupts = arm.interrupts;
    assert(!memcmp(&before, &usb, sizeof usb));
    assert(!memcmp(&before_arm, &arm, sizeof arm));
    assert(resets == 0);
}
static void reject(int expected, unsigned controller) {
    usb_state before = usb;
    arm_state before_arm = arm;
    interrupt_state before_intr = intr;
    pn_usb_cable_receipt r;
    assert(pn_usb_vbus_event(controller, false, &r) == expected);
    assert(r.status == expected && r.otg_before == r.otg_after && !r.latched_edges);
    assert(!memcmp(&before, &usb, sizeof usb));
    assert(!memcmp(&before_arm, &arm, sizeof arm));
    assert(!memcmp(&before_intr, &intr, sizeof intr));
    assert(int_checks == 0 && resets == 0);
    ++tests;
}
int main(void) {
    assert(sizeof(usb_state) == 40);
    pn_usb_cable_receipt r;
    /* All combinations of the five relevant enables: latches persist even
     * while masked, and native W1C/enable writes control actual VIC delivery. */
    for (unsigned mask = 0; mask < 32; ++mask) {
        base(mask << 24);
        usb_state old = usb; arm_state old_arm = arm;
        assert(pn_usb_vbus_event(0, false, &r) == PN_CABLE_APPLIED);
        assert(r.latched_edges == 0x001e0000);
        assert(usb.otgsc == (mask << 24 | 0x001e1120));
        assert(!!(intr.active & 1u << INT_USB) == !!(mask & 0x1e));
        assert(!!(arm.interrupts & 0x80) == !!(mask & 0x1e));
        no_other_writes(old, old_arm);
        usb_write_word(0xb00001a4, mask << 24 | 0x1e0020);
        assert(!(intr.active & 1u << INT_USB) && !(arm.interrupts & 0x80));
        unsigned prior_checks = int_checks;
        assert(pn_usb_vbus_event(0, false, &r) == PN_CABLE_UNCHANGED);
        assert(!r.latched_edges && int_checks == prior_checks);
        assert(pn_usb_vbus_event(0, true, &r) == PN_CABLE_APPLIED);
        assert(r.latched_edges == 0x000e0000); /* BSEIS is NOT set on rising VBUS. */
        assert(usb.otgsc == (mask << 24 | 0x000e0f20));
        no_other_writes(old, old_arm);
        ++tests;
    }
    base(0);
    assert(pn_usb_vbus_event(0, false, &r) == PN_CABLE_APPLIED);
    usb_write_word(0xb00001a4, 0x08000020); /* enable existing latched BSVIS */
    assert(intr.active & 1u << INT_USB);
    usb_write_word(0xb00001a4, 0x08080020);
    assert(!(intr.active & 1u << INT_USB)); ++tests;
    base(0x1f000000);
    usb.otgsc |= 0x00610040; /* retain unrelated ID/1ms/data-pulse/control */
    assert(pn_usb_vbus_event(0, false, &r) == PN_CABLE_APPLIED);
    assert((usb.otgsc & 0x00610040) == 0x00610040); ++tests;
    for (unsigned gates = 1; gates < 8; ++gates) {
        base(0x1f000000);
        pmu.disable2 = ((gates & 1) ? 4 : 0) | ((gates & 2) ? 0x400 : 0);
        pmu.disable = (gates & 4) ? 0x20 : 0;
        reject(PN_CABLE_GATED, 0);
    }
    for (unsigned mode = 0; mode < 4; ++mode) if (mode != 2) {
        base(0); usb_write_word(0xb00001a8, mode); reject(PN_CABLE_MODE, 0);
    }
    for (unsigned mode = 1; mode < 4; ++mode) {
        base(0); usb_write_word(0xb40001a8, mode); reject(PN_CABLE_SECONDARY_ACTIVE, 0);
    }
    base(0); emu_snapshot snap = {0}; snap.header.version = SNAPSHOT_VER;
    assert(pn_usbmode_resume(&snap)); reject(PN_CABLE_MODE_UNKNOWN, 0);
    for (unsigned input = 0; input < 32; ++input) if (input != 0x0f && input != 0x11) {
        base(0); usb.otgsc = (usb.otgsc & ~0x1f00u) | input << 8;
        reject(PN_CABLE_LEVELS, 0);
    }
    base(0); product = 0x100; reject(PN_CABLE_MODEL, 0);
    base(0); product = 0x1c0; reject(PN_CABLE_MODEL, 0);
    base(0); reject(PN_CABLE_CONTROLLER, 1);
    base(0); reject(PN_CABLE_CONTROLLER, 2);
    base(0x1f000000);
    assert(pn_usb_vbus_event(0, false, &r) == 0);
    assert(usb_suspend(&snap)); memset(&usb, 0, sizeof usb); assert(usb_resume(&snap));
    assert(usb.otgsc == 0x1f1e1120); ++tests;
    usb_write_word(0xb0000140, 2); /* native guest controller reset */
    assert(usb.otgsc == 0x1120 && pn_usbmode_value(0) == 0);
    assert(resets == 1); ++tests;
    usb_reset(); /* modeled CPU reset retains the same external input */
    assert(usb.otgsc == 0x1120 && pn_usbmode_known_mask() == 3); ++tests;
    base(0); usb_write_word(0xb0000140, 2);
    assert(usb.otgsc == 0xf20); ++tests;
    /* Execute the unchanged timer implementation at its scheduler input
     * frequency. Native IRQ delivery may coalesce if a guest masks IRQ. */
    timer_cx_reset();
    timer_cx_write(0x900d0008, 0x66);
    timer_cx_write(0x900d0000, 20);
    timer_cx_write(0x900d0008, 0xe6);
    unsigned first = 0, last = 0, edges = 0;
    const timer_cx_state *timers = pn_observe_cx_timers();
    for (unsigned tick = 1; tick <= 32768; ++tick) {
        timer_cx_advance(2);
        if (timers->timer[2][0].interrupt) {
            if (!first) first = tick;
            else assert(tick - last == 336);
            last = tick; ++edges;
            timer_cx_write(0x900d000c, 1);
        }
    }
    assert(first == 320 && edges == 97 && last == 32576); ++tests;
    printf("{\"passed\":true,\"cases\":%u,\"timer_input_hz\":32768,\"timer_first_edge\":%u,\"timer_period\":336,\"timer_edges_in_32768_inputs\":%u,\"NAND_opened\":false,\"guest_executed\":false}\n", tests, first, edges);
    return 0;
}
