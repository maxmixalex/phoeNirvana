/* Host-only frontend fixture; the actual core is tested by usb_cable.c. */
#include <cassert>
#include <cinttypes>
#include <cstdio>
#include <cstdint>
#include <vector>
#include <deque>
#include <string>
#include "core-usb-pmu-pl022-v2/emu.h"
#include "core-usb-pmu-pl022-v2/interrupt.h"
#include "core-usb-pmu-pl022-v2/usb.h"
static FILE *trace_file;
static uint64_t steps;
static bool usblink_connected, usblink_sending;
bool exiting;
static int usblink_state;
static unsigned queue_size, calls;
static const char *stop_reason;
static std::deque<std::vector<uint8_t>> nnse_host_packets;
usb_state usb;
interrupt_state intr;
unsigned usblink_queue_size() { return queue_size; }
extern "C" uint32_t pn_usbmode_value(unsigned c) { return c ? 0 : 2; }
extern "C" uint32_t pn_usbmode_known_mask() { return 3; }
extern "C" uint32_t pn_usb_pmu_missing(unsigned) { return 0; }
extern "C" int pn_usb_vbus_event(unsigned, bool present, pn_usb_cable_receipt *r) {
    ++calls; r->status = 0; r->present = present; return 0;
}
#include "usb_cable_frontend.inc"
static void reset() {
    pn_cable_events.clear(); pn_cable_failed = false;
    usblink_connected = usblink_sending = exiting = false;
    usblink_state = queue_size = calls = 0;
    nnse_host_packets.clear();
}
int main(int argc, char **argv) {
    assert(argc == 2); trace_file = fopen(argv[1], "w"); assert(trace_file);
    unsigned cases = 0;
    reset(); assert(pn_cable_complete()); ++cases;
    assert(pn_cable_add(1000000, 0));
    assert(!pn_cable_add(1000000, 1)); assert(!pn_cable_add(0, 1));
    assert(!pn_cable_add(2000000, 2)); assert(!pn_cable_complete()); ++cases;
    steps = 123; pn_cable_poll(999999); assert(calls == 0); ++cases;
    pn_cable_poll(10000000); assert(calls == 1 && pn_cable_complete());
    assert(pn_cable_events[0].applied_ns == 10000000 && pn_cable_events[0].step == 123); ++cases;
    pn_cable_poll(20000000); assert(calls == 1); ++cases;
    for (unsigned k = 0; k < 5; ++k) {
        reset(); assert(pn_cable_add(1, 0));
        if (k == 0) usblink_connected = true;
        if (k == 1) usblink_state = 1;
        if (k == 2) usblink_sending = true;
        if (k == 3) queue_size = 1;
        if (k == 4) nnse_host_packets.push_back({1});
        pn_cable_poll(10000000);
        assert(calls == 0 && pn_cable_failed && exiting && !pn_cable_complete());
        assert(pn_cable_events[0].receipt.status == PN_CABLE_HOST_BUSY); ++cases;
    }
    reset(); for (unsigned k = 0; k < 64; ++k) assert(pn_cable_add(k, k & 1));
    assert(!pn_cable_add(64, 0)); ++cases;
    assert(!ferror(trace_file)); assert(fclose(trace_file) == 0);
    printf("{\"passed\":true,\"cases\":%u,\"NAND_opened\":false,\"guest_executed\":false}\n", cases);
}
