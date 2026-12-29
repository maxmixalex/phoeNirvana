// phoeNirvana's observation frontend for pinned Firebird (GPL-3.0).
// Direct-payload reset state is a diagnostic experiment, not a Boot2 handoff.
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <vector>
#include <unistd.h>
#include <sys/stat.h>
#include "model_profile.h"
#include <ctime>

#include "core-usb-pmu-pl022-v2/debug.h"
#include "core-usb-pmu-pl022-v2/emu.h"
#include "core-usb-pmu-pl022-v2/flash.h"
#include "core-usb-pmu-pl022-v2/mem.h"
#include "core-usb-pmu-pl022-v2/mmu.h"
#include "core-usb-pmu-pl022-v2/os/os.h"
#include "core-usb-pmu-pl022-v2/schedule.h"
#include "core-usb-pmu-pl022-v2/translate.h"
#include "core-usb-pmu-pl022-v2/usblink_queue.h"
#include "core-usb-pmu-pl022-v2/usb.h"
#include "core-usb-pmu-pl022-v2/usb_cx2.h"
#include "core-usb-pmu-pl022-v2/usblink_cx2.h"
#include "core-usb-pmu-pl022-v2/lcd.h"
#include "core-usb-pmu-pl022-v2/keypad.h"
#include "core-usb-pmu-pl022-v2/interrupt.h"
#include "core-usb-pmu-pl022-v2/misc.h"

// Read-only host observation of the unchanged device state. This avoids MMIO
// reads, which in Firebird can themselves advance the emulated cycle counter.
extern "C" const timer_cx_state *pn_observe_cx_timers();
extern "C" const lcd_state *pn_observe_lcd();

static FILE *trace_file;
static uint64_t steps, step_limit = 1000000, trace_limit = 100000, io_count, bad_count;
static uint32_t current_pc, stop_pc;
static bool have_stop_pc, stop_on_bad, debugger_seen;
static bool stop_on_fault;
static int halted_exception = -1;
static bool observe_only;
static const char *stop_reason = "not-started";
static uint64_t trace_start;
static uint64_t io_trace_limit = 200000;
// Keep complete coverage counts even when the detailed MMIO trace is capped.
// These are host observations and do not affect any emulated device state.
static uint64_t io_reads_by_region[65536], io_writes_by_region[65536];
struct TraceState { uint64_t step; uint32_t pc, insn, width, cpsr, control, ttbr, regs[16]; };
static TraceState tail[256];
static bool record_instruction_tail = true;
struct Watch { uint32_t address, size; };
static std::vector<Watch> watches;
struct PcWatch { uint32_t address; uint64_t hits; };
static std::vector<PcWatch> pc_watches;
static uint64_t pc_watch_limit = 1000;
static bool have_redirect, redirected;
static uint32_t redirect_from, redirect_to;
static const char *send_os_path;
static uint64_t send_os_after;
static bool send_os_started;
static int send_os_progress = -2;
struct KeyEvent { uint64_t at; int row, col; bool pressed, applied; };
static std::vector<KeyEvent> key_events;
static std::vector<KeyEvent> timed_key_events; // at is guest nanoseconds here
static uint64_t guest_time_limit_ns;
struct TouchEvent { uint64_t at; float x, y; bool contact, down, applied; };
static std::vector<TouchEvent> touch_events;
static std::vector<TouchEvent> timed_touch_events;
enum UsbKind { USB_PUT, USB_MKDIR, USB_GET, USB_DELETE, USB_DIRLIST };
struct UsbEntry { std::string name; uint32_t bytes; bool directory; };
struct UsbAction { UsbKind kind; std::string local, remote; int progress; bool finished; std::vector<UsbEntry> entries; };
static std::vector<UsbAction> usb_actions;
struct UsbReset { uint64_t at; bool applied; };
static std::vector<UsbReset> usb_resets;
static std::vector<UsbReset> timed_usb_resets;
static uint64_t usb_after;
static bool timed_usb_after;
static bool usb_actions_started, stop_after_usb;
static bool nnse_on_legacy;
static std::deque<std::vector<uint8_t>> nnse_host_packets;
struct UsbDescriptorRead { uint16_t value, language; bool started, received, complete; std::vector<uint8_t> data; };
static bool usb_descriptors_requested, usb_descriptors_done;
static std::vector<UsbDescriptorRead> usb_descriptors;
static size_t usb_descriptor_index;
static uint64_t wall_seconds;
static std::chrono::steady_clock::time_point wall_deadline;
static std::chrono::steady_clock::time_point execution_started, execution_finished;
static bool observing;
static uint64_t scheduler_seconds, reset_fraction_ns, scheduler_resets, machine_resets;
static uint64_t scheduler_event_counts[SCHED_NUM_ITEMS], exception_counts[8];
static uint64_t usb_packet_counts[3], usb_packet_bytes[3];
static unsigned scheduler_active_highwater;
static uint32_t last_power_observation[6];
static bool have_power_observation;
static const char *observed_model;
struct ObservationEvent { uint64_t at, applied_ns; bool applied; };
static std::vector<ObservationEvent> sample_events, frame_events;
static std::string sample_directory, frame_directory;
static void poll_observations(uint64_t now);
extern "C" void usblink_timer();
extern "C" void usb_receive_packet(int endpoint, const void *packet, uint32_t size);
extern "C" void usb_receive_setup_packet(int endpoint, const void *packet);

// NNSE is a host protocol, independent of the calculator's USB controller.
// New firmware speaks it through the retained TDI driver on an old ASIC.
// The original device functions still perform all TD, memory and IRQ work.
extern "C" bool pn_usb_use_nnse() { return emulate_cx2 || nnse_on_legacy; }
extern "C" void pn_usb_host_reset() { nnse_host_packets.clear(); }
extern "C" void pn_usb_nnse_flush(int endpoint) {
    if (!nnse_on_legacy || emulate_cx2 || endpoint != 1 || nnse_host_packets.empty() || !(usb.epsr & 2)) return;
    auto packet = std::move(nnse_host_packets.front());
    nnse_host_packets.pop_front();
    usb_receive_packet(endpoint, packet.data(), uint32_t(packet.size()));
}
extern "C" bool pn_usb_nnse_transmit(uint8_t endpoint, const uint8_t *data, size_t size) {
    if (emulate_cx2) return usb_cx2_packet_to_calc(endpoint, data, size);
    if (!nnse_on_legacy || endpoint != 1 || size > 1023) return false;
    nnse_host_packets.emplace_back(data, data + size);
    // The upstream NNSE codec expects a short USB packet, as on CX II.
    if (!(size & 63)) nnse_host_packets.back().push_back(0);
    pn_usb_nnse_flush(endpoint);
    return true;
}

static uint64_t initial_phase_ns;
static uint32_t initial_phase_ticks, initial_phase_cpu_hz;
static uint64_t clock_phase_ns() {
    uint32_t tick=0;uint64_t ns=0;
    if (!pn_phase_clock(&tick,&ns)) pn_phase_fault("unknown-or-invalid-clock-observation");
    return ns;
}
static uint64_t guest_now_ns() {
    uint64_t elapsed=0;
    if (!pn_phase_elapsed(scheduler_seconds,reset_fraction_ns,clock_phase_ns(),initial_phase_ns,&elapsed))
        pn_phase_fault("relative-elapsed-underflow-or-overflow");
    return elapsed;
}

// Optionally advance the RTC from the same oscillator as the guest timers.
// The unmodified wall clock can appear frozen in a fast WFI loop. Retain it
// for normal runs. An explicit epoch sets the oscillator before rtc.offset.
static bool scheduler_rtc;
static uint32_t rtc_epoch;
extern "C" uint32_t pn_rtc_seconds() {
    return scheduler_rtc ? rtc_epoch + uint32_t(observing ? guest_now_ns() / 1000000000ULL : 0) : uint32_t(std::time(nullptr));
}
extern "C" void pn_schedule_second() { if (observing) ++scheduler_seconds; }
extern "C" void pn_schedule_reset() {
    if (observing) {
        const uint64_t prior=clock_phase_ns();
        if (UINT64_MAX-reset_fraction_ns<prior) { pn_phase_fault("reset-fraction-overflow"); return; }
        reset_fraction_ns+=prior;++scheduler_resets;
        if(trace_file) fprintf(trace_file,"{\"kind\":\"scheduler-phase-real-reset\",\"previous_phase_ns\":%" PRIu64 ",\"accumulated_reset_fraction_ns\":%" PRIu64 "}\n",prior,reset_fraction_ns);
    }
}
extern "C" void pn_machine_reset() { if (observing) ++machine_resets; }
extern "C" void pn_schedule_event(int index) {
    if (!observing) return;
    if (index >= 0 && index < SCHED_NUM_ITEMS) ++scheduler_event_counts[index];
    unsigned active = 0;
    for (const auto &item : sched.items) if (item.proc && item.second >= 0) ++active;
    scheduler_active_highwater = std::max(scheduler_active_highwater, active);
}
extern "C" void pn_cpu_exception(int type) {
    if (!observing || type < 0 || type >= 8) return;
    ++exception_counts[type];
    if (trace_file && exception_counts[type] <= 256 &&
            (type == EX_UNDEFINED || type == EX_PREFETCH_ABORT || type == EX_DATA_ABORT))
        fprintf(trace_file, "{\"kind\":\"cpu-exception\",\"step\":%" PRIu64 ",\"vector\":%d,\"count\":%" PRIu64 ",\"last_instruction_pc\":%u,\"exception_entry_pc\":%u,\"cpsr\":%u,\"fault_address\":%u,\"data_status\":%u,\"instruction_status\":%u}\n",
                steps, type, exception_counts[type], current_pc, arm.reg[15], get_cpsr(),
                arm.fault_address, arm.data_fault_status, arm.instruction_fault_status);
}

extern "C" bool pn_stop_cpu_exception(int type) {
    if (!stop_on_fault || (type != EX_UNDEFINED && type != EX_PREFETCH_ABORT && type != EX_DATA_ABORT)) return false;
    halted_exception = type;
    stop_reason = "cpu-fault-before-vector";
    exiting = true;
    return true;
}

extern "C" void pn_usb_packet(int direction, int endpoint, const void *buffer, uint32_t size) {
    if (!observing || direction < 0 || direction >= 3) return;
    ++usb_packet_counts[direction];
    usb_packet_bytes[direction] += size;
    if (direction == 2 && endpoint == 0 && size && usb_descriptor_index < usb_descriptors.size()) {
        auto &request = usb_descriptors[usb_descriptor_index];
        if (request.started && !request.complete) {
            const auto *bytes = static_cast<const uint8_t *>(buffer);
            request.data.insert(request.data.end(), bytes, bytes + size);
            request.received = true;
        }
    }
    if (!trace_file || usb_packet_counts[direction] > 512) return;
    const auto *bytes = static_cast<const uint8_t *>(buffer);
    const uint32_t recorded = std::min(size, 128u);
    fprintf(trace_file, "{\"kind\":\"usb-packet\",\"step\":%" PRIu64 ",\"direction\":%d,\"endpoint\":%d,\"bytes\":%u,\"recorded_bytes\":%u,\"prefix_hex\":\"",
            steps, direction, endpoint, size, recorded);
    for (uint32_t i = 0; i < recorded; ++i) fprintf(trace_file, "%02x", bytes[i]);
    fputs("\"}\n", trace_file);
}

static const char *usb_kind_name(UsbKind kind) {
    switch (kind) {
        case USB_PUT: return "put-file";
        case USB_MKDIR: return "mkdir";
        case USB_GET: return "get-file";
        case USB_DELETE: return "delete-file";
        case USB_DIRLIST: return "dirlist";
    }
    return "unknown";
}

static std::string json_string(const std::string &value) {
    std::string out = "\"";
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') { out += '\\'; out += char(c); }
        else if (c < 32) { char b[7]; snprintf(b, sizeof b, "\\u%04x", c); out += b; }
        else out += char(c);
    }
    return out + "\"";
}

static void usb_progress(int progress, void *) {
    send_os_progress = progress;
    fprintf(stderr, "OS transfer progress: %d\n", progress);
}

static bool wall_expired() {
    if (wall_seconds && std::chrono::steady_clock::now() >= wall_deadline) {
        exiting = true;
        stop_reason = "wall-time-limit";
        return true;
    }
    return false;
}

static void usb_maybe_finish() {
    if (stop_after_usb && (!usb_descriptors_requested || usb_descriptors_done) &&
            std::all_of(usb_actions.begin(), usb_actions.end(), [](const UsbAction &a) { return a.finished; })) {
        bool failed = std::any_of(usb_actions.begin(), usb_actions.end(), [](const UsbAction &a) { return a.progress != 100; });
        stop_reason = failed ? "usb-actions-failed" : "usb-actions-complete";
        exiting = true;
    }
}

static void file_progress(int progress, void *data) {
    auto &action = *static_cast<UsbAction *>(data);
    action.progress = progress;
    action.finished = progress < 0 || progress == 100;
    size_t index = &action - usb_actions.data();
    fprintf(stderr, "USB action %zu (%s %s) progress: %d\n", index,
            usb_kind_name(action.kind), action.remote.c_str(), progress);
    if (trace_file) fprintf(trace_file, "{\"kind\":\"usb-progress\",\"step\":%" PRIu64 ",\"action\":%zu,\"progress\":%d}\n", steps, index, progress);
    usb_maybe_finish();
}

static void usb_descriptor_poll() {
    if (!usb_descriptors_requested || usb_descriptors_done || !usblink_connected || emulate_cx2) return;
    if (usb_descriptors.empty()) usb_descriptors.push_back({0x100, 0, false, false, false, {}});
    auto &request = usb_descriptors[usb_descriptor_index];
    if (!request.started) {
        usb_setup setup{0x80, 6, request.value, request.language, uint16_t(request.value == 0x100 ? 18 : 255)};
        request.started = true;
        usb_receive_setup_packet(0, &setup);
    } else if (request.received && (usb.epsr & 1)) {
        usb_receive_packet(0, nullptr, 0);
        request.complete = true;
        if (request.value == 0x100) {
            usb_descriptors.push_back({0x200, 0, false, false, false, {}});
            usb_descriptors.push_back({0x300, 0, false, false, false, {}});
        } else if (request.value == 0x300 && request.data.size() >= 4 && usb_descriptors[0].data.size() >= 18) {
            uint16_t language = uint16_t(request.data[2]) | uint16_t(request.data[3]) << 8;
            const auto device = usb_descriptors[0].data;
            for (size_t offset : {14u, 15u, 16u}) {
                uint8_t index = device[offset];
                if (index) usb_descriptors.push_back({uint16_t(0x300 | index), language, false, false, false, {}});
            }
        }
        ++usb_descriptor_index;
        if (usb_descriptor_index == usb_descriptors.size()) { usb_descriptors_done = true; usb_maybe_finish(); }
    }
}

static void usb_queue_actions();
static void usb_reenumerate(UsbReset &event, bool timed) {
    event.applied = true;
    usblink_queue_reset();
    usblink_connect();
    if (trace_file) fprintf(trace_file, "{\"kind\":\"usb-host-reenumeration\",\"step\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ",\"timing\":\"%s\",\"requested\":%" PRIu64 ",\"physical_cable_removal\":false}\n",
            steps, guest_now_ns(), timed ? "guest-ns" : "instructions", event.at);
}

static void poll_timed_inputs() {
    if (!observing) return;
    const uint64_t now = guest_now_ns();
    for (auto &event : timed_usb_resets) if (!event.applied && now >= event.at)
        usb_reenumerate(event, true);
    if (timed_usb_after && now >= usb_after) usb_queue_actions();
    for (auto &key : timed_key_events) if (!key.applied && now >= key.at) {
        keypad_set_key(key.row, key.col, key.pressed);
        key.applied = true;
        if (trace_file) fprintf(trace_file, "{\"kind\":\"guest-time-key-event\",\"step\":%" PRIu64 ",\"requested_ns\":%" PRIu64 ",\"applied_ns\":%" PRIu64 ",\"row\":%d,\"col\":%d,\"pressed\":%s}\n",
                steps, key.at, now, key.row, key.col, key.pressed ? "true" : "false");
    }
    for (auto &touch : timed_touch_events) if (!touch.applied && now >= touch.at) {
        touchpad_set_state(touch.x, touch.y, touch.contact, touch.down);
        touch.applied = true;
        if (trace_file) fprintf(trace_file, "{\"kind\":\"guest-time-touch-event\",\"step\":%" PRIu64 ",\"requested_ns\":%" PRIu64 ",\"applied_ns\":%" PRIu64 ",\"x\":%.9g,\"y\":%.9g,\"contact\":%s,\"down\":%s}\n",
                steps, touch.at, now, double(touch.x), double(touch.y), touch.contact ? "true" : "false", touch.down ? "true" : "false");
    }
    poll_observations(now);
    if (guest_time_limit_ns && now >= guest_time_limit_ns) { stop_reason = "guest-time-limit"; exiting = true; }
    uint32_t values[6] = {pmu.clocks, pmu.wake_mask, pmu.disable, pmu.disable2,
                         uint32_t(pmu.on_irq_enabled), pn_observe_lcd()->control};
    if (trace_file && (!have_power_observation || memcmp(values, last_power_observation, sizeof values))) {
        fprintf(trace_file, "{\"kind\":\"power-state\",\"step\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ",\"clocks\":%u,\"wake_mask\":%u,\"disable\":%u,\"disable2\":%u,\"on_irq_enabled\":%s,\"lcd_control\":%u}\n",
                steps, now, values[0], values[1], values[2], values[3], values[4] ? "true" : "false", values[5]);
        memcpy(last_power_observation, values, sizeof values);
        have_power_observation = true;
    }
}

static void directory_progress(struct usblink_file *file, bool error, void *data) {
    auto &action = *static_cast<UsbAction *>(data);
    if (file) action.entries.push_back({file->filename, file->size, file->is_dir});
    else file_progress(error ? -1 : 100, data);
}

static void usb_queue_actions() {
    if (usb_actions_started || (usb_actions.empty() && !usb_descriptors_requested)) return;
    usb_actions_started = true;
    if (usb_actions.empty()) usblink_connect();
    for (auto &action : usb_actions) {
        switch (action.kind) {
            case USB_PUT: usblink_queue_put_file(action.local, action.remote, file_progress, &action); break;
            case USB_MKDIR: usblink_queue_new_dir(action.remote, file_progress, &action); break;
            case USB_GET: usblink_queue_download(action.remote, action.local, file_progress, &action); break;
            case USB_DELETE: usblink_queue_delete(action.remote, false, file_progress, &action); break;
            case USB_DIRLIST: usblink_queue_dirlist(action.remote, directory_progress, &action); break;
        }
    }
    if (trace_file) fprintf(trace_file, "{\"kind\":\"usb-actions-queued\",\"step\":%" PRIu64 ",\"guest_ns\":%" PRIu64 ",\"timing\":\"%s\",\"requested\":%" PRIu64 ",\"count\":%zu}\n",
            steps, guest_now_ns(), timed_usb_after ? "guest-ns" : "instructions", usb_after, usb_actions.size());
}

static void io_timer_event(int index) {
    event_repeat(index, 27000000 / 100);
    usblink_timer();
    usblink_queue_do();
    usb_descriptor_poll();
    poll_timed_inputs();
    wall_expired();
}

static void print_instruction(FILE *out, const char *kind, const TraceState &t, uint64_t hit = 0) {
    fprintf(out, "{\"kind\":\"%s\",\"step\":%" PRIu64 ",\"pc\":%u,\"opcode\":%u,\"width\":%u,\"cpsr\":%u,\"control\":%u,\"ttbr\":%u,\"registers\":[",
            kind, t.step, t.pc, t.insn, t.width, t.cpsr, t.control, t.ttbr);
    for (int i = 0; i < 16; ++i) fprintf(out, "%s%u", i ? "," : "", t.regs[i]);
    fputs("]", out);
    if (hit) fprintf(out, ",\"hit\":%" PRIu64, hit);
    fputs("}\n", out);
}


static uint64_t pn_phase_faults;
extern "C" void pn_phase_fault(const char *reason) {
    ++pn_phase_faults;
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"scheduler-phase-model-fault\",\"reason\":\"%s\",\"step\":%" PRIu64 ","
        "\"pc\":%u,\"physical_fault_asserted\":false}\n", reason, steps, current_pc);
    fprintf(stderr,"Scheduler phase validation fault: %s\n",reason);
    stop_reason="scheduler-phase-model-fault";exiting=true;
}
static void pn_print_phase(FILE *out) {
    uint32_t tick=0;uint64_t ns=0;const bool valid=pn_phase_clock(&tick,&ns);
    fprintf(out,",\"scheduler_phase\":{\"known\":%s,\"origin\":\"%s\",\"numeric_valid\":%s,"
        "\"ticks\":%u,\"nanoseconds\":%" PRIu64 ",\"cycle_delta\":%d,\"fault_count\":%" PRIu64 ","
        "\"legacy_snapshot_execution_allowed\":false,\"resume_forces_phase_zero\":false}",
        pn_phase_known()?"true":"false",pn_phase_origin()==2?"snapshot-exact-extension":pn_phase_origin()==1?"actual-model-reset":"unknown-from-legacy-snapshot",
        valid?"true":"false",tick,ns,cycle_count_delta,pn_phase_faults);
}
static uint64_t pn_pwm_faults, pn_pwm_reads, pn_pwm_writes, pn_pwm_trace_count;
extern "C" void pn_pwm_event(unsigned writing, uint32_t value, unsigned origin) {
    if (writing) ++pn_pwm_writes; else ++pn_pwm_reads;
    if (!trace_file || pn_pwm_trace_count >= 32) return;
    ++pn_pwm_trace_count;
    fprintf(trace_file,
        "{\"kind\":\"pwm-fullword-event\",\"step\":%" PRIu64 ",\"pc\":%u,"
        "\"write\":%s,\"address\":%u,\"width\":4,\"value\":%u,\"origin\":%u,"
        "\"actual_word_write_source\":%s,\"physical_brightness_verified\":false}\n",
        steps ? steps - 1 : 0, current_pc, writing ? "true" : "false", 0x900f0020u,
        value, origin, origin == 2 ? "true" : "false");
}
extern "C" void pn_pwm_fault(const char *reason, uint32_t address, uint32_t width, int writing) {
    ++pn_pwm_faults; ++bad_count;
    const pn_pwm_state *s = pn_pwm_observe();
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"pwm-register-model-fault\",\"reason\":\"%s\",\"step\":%" PRIu64 ","
        "\"pc\":%u,\"address\":%u,\"width\":%u,\"write\":%s,\"full_word_known\":%s,"
        "\"legacy_low_byte_only\":%u,\"physical_fault_asserted\":false}\n",
        reason, steps ? steps - 1 : 0, current_pc, address, width, writing ? "true" : "false",
        s->known ? "true" : "false", hdq1w.lcd_contrast);
    fprintf(stderr, "PWM validation fault: %s pc=%08x addr=%08x width=%u write=%d\n",
            reason, current_pc, address, width, writing);
    stop_reason = "pwm-register-model-fault"; exiting = true; return_to_loop();
}
static void pn_print_pwm(FILE *out) {
    const pn_pwm_state *s = pn_pwm_observe();
    fprintf(out, ",\"pwm\":{\"full_word_known\":%s,\"value\":%u,\"origin\":\"%s\","
        "\"actual_word_write_source\":%s,\"legacy_low_byte\":%u,"
        "\"model_reset_zero_assumption\":true,\"physical_reset_value_known\":false,"
        "\"reads_this_run\":%" PRIu64 ",\"actual_word_writes_this_run\":%" PRIu64 ","
        "\"fault_count\":%" PRIu64 ",\"trace_count\":%" PRIu64 ",\"trace_limit\":32,"
        "\"physical_brightness_verified\":false,\"electrical_timing_verified\":false,"
        "\"manufacturer_default_used_to_fill_unknown_bits\":false}",
        s->known ? "true" : "false", s->value,
        s->origin == 2 ? "actual-cpu-word-write" : s->origin == 1 ? "model-reset-assumption" : "unknown-from-legacy-snapshot",
        s->known && s->origin == 2 ? "true" : "false", hdq1w.lcd_contrast,
        pn_pwm_reads, pn_pwm_writes, pn_pwm_faults, pn_pwm_trace_count);
}

static uint64_t pn_pl022_faults, pn_pl022_frames, pn_pl022_unknown_reads;
static uint64_t pn_pl022_asic_writes, pn_pl022_trace_count;
extern "C" void pn_pl022_event(unsigned kind, uint32_t value, unsigned known, unsigned bits) {
    if (kind == 0) ++pn_pl022_frames;
    else if (kind == 1) ++pn_pl022_unknown_reads;
    else if (kind == 2) ++pn_pl022_asic_writes;
    if (!trace_file || pn_pl022_trace_count >= 32) return;
    ++pn_pl022_trace_count;
    const pn_pl022_state *s = pn_pl022_observe();
    fprintf(trace_file,
        "{\"kind\":\"pl022-functional-event\",\"event\":\"%s\",\"step\":%" PRIu64 ","
        "\"pc\":%u,\"value\":%u,\"rx_value_known\":%s,\"bits\":%u,"
        "\"cr0\":%u,\"cr1\":%u,\"cpsr\":%u,\"gate18\":%u,\"asic_bit800\":%u,"
        "\"panel_response_verified\":false,\"physical_timing_verified\":false,"
        "\"nonloopback_rx_is_unmodeled_token\":true}\n",
        kind == 0 ? "frame-completed-in-model" : kind == 1 ? "unknown-rx-token-pop" : "asic-bit800-cpu-write",
        steps ? steps - 1 : 0, current_pc, value, known ? "true" : "false", bits,
        s->cr0, s->cr1, s->cpsr, pmu.disable, s->asic_power);
}
extern "C" void pn_pl022_fault(const char *reason, uint32_t address, uint32_t value,
                                uint32_t width, int writing) {
    ++pn_pl022_faults; ++bad_count;
    const pn_pl022_state *s = pn_pl022_observe();
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"pl022-model-fault\",\"reason\":\"%s\",\"step\":%" PRIu64 ","
        "\"pc\":%u,\"address\":%u,\"value\":%u,\"width\":%u,\"write\":%s,"
        "\"state_known\":%s,\"asic_known\":%s,\"gate18\":%u,\"asic_bit800\":%u,"
        "\"tx_count\":%u,\"rx_count\":%u,\"physical_fault_asserted\":false}\n",
        reason, steps ? steps - 1 : 0, current_pc, address, value, width, writing ? "true" : "false",
        s->known ? "true" : "false", s->asic_known ? "true" : "false", pmu.disable,
        s->asic_power, s->tx_count, s->rx_count);
    fprintf(stderr, "PL022 validation fault: %s pc=%08x addr=%08x width=%u write=%d\n",
            reason, current_pc, address, width, writing);
    stop_reason = "pl022-model-fault"; exiting = true; return_to_loop();
}
static void pn_print_pl022(FILE *out) {
    const pn_pl022_state *s = pn_pl022_observe();
    fprintf(out, ",\"pl022\":{\"state_known\":%s,\"state_origin\":\"%s\","
        "\"asic_bit800\":%u,\"asic_known\":%s,\"asic_origin\":\"%s\","
        "\"asic_other_bits_modeled\":false,\"asic_physical_reset_value_known\":false,"
        "\"asic_model_reset_assumption\":\"closed bit800\","
        "\"cr0\":%u,\"cr1\":%u,\"cpsr\":%u,\"imsc\":%u,\"dmacr\":%u,"
        "\"written_register_mask\":%u,\"tx_count\":%u,\"rx_count\":%u,\"rx_known_mask\":%u,"
        "\"sr_numeric_valid\":%s,\"sr_derived\":%u,\"ris_derived\":%u,\"overrun\":%s,"
        "\"frames_completed_in_model\":%" PRIu64 ",\"unknown_rx_reads\":%" PRIu64 ","
        "\"asic_cpu_writes\":%" PRIu64 ",\"trace_count\":%" PRIu64 ",\"trace_limit\":32,"
        "\"fault_count\":%" PRIu64 ",\"zero_delay_frames\":true,"
        "\"panel_response_verified\":false,\"panel_id_injected\":false,"
        "\"physical_timing_verified\":false,\"irq_delivery_modeled\":false,\"dma_engine_modeled\":false}",
        s->known ? "true" : "false", s->known ? "actual-model-reset-and-guest-mmio" : "unknown-from-legacy-snapshot",
        s->asic_power, s->asic_known ? "true" : "false",
        s->asic_origin == 2 ? "actual-cpu-write" : s->asic_origin == 1 ? "model-reset-assumption" : "unknown-from-legacy-snapshot",
        s->cr0, s->cr1, s->cpsr, s->imsc, s->dmacr, s->written_mask, s->tx_count,
        s->rx_count, s->rx_known, s->known ? "true" : "false", pn_pl022_status(),
        pn_pl022_raw_interrupts(), s->overrun ? "true" : "false", pn_pl022_frames,
        pn_pl022_unknown_reads, pn_pl022_asic_writes, pn_pl022_trace_count, pn_pl022_faults);
}

/* Observation of one deliberately unmodeled gate-off register read. */
static uint64_t pn_gated_mode_reads, pn_gated_mode_reads_by_controller[2];
static uint64_t pn_gated_mode_trace_count;
static const uint64_t pn_gated_mode_trace_limit = 16;
extern "C" void pn_usb_pmu_unmodeled_mode_read(uint32_t address, uint32_t missing) {
    const unsigned controller = (address >> 26) & 1u;
    ++pn_gated_mode_reads;
    ++pn_gated_mode_reads_by_controller[controller];
    if (trace_file && pn_gated_mode_trace_count < pn_gated_mode_trace_limit) {
        ++pn_gated_mode_trace_count;
        fprintf(trace_file,
            "{\"kind\":\"usb-pmu-gated-mode-read-unmodeled\",\"step\":%" PRIu64 ","
            "\"pc\":%u,\"address\":%u,\"width\":4,\"write\":false,\"controller\":%u,"
            "\"gate18\":%u,\"gate20\":%u,\"missing_mask\":%u,\"mode_value\":%u,"
            "\"mode_known\":%s,\"gate_behavior_unmodeled\":true,"
            "\"physical_accessibility_verified\":false,\"trace_limit\":16}\n",
            steps ? steps - 1 : 0, current_pc, address, controller,
            pmu.disable, pmu.disable2, missing, pn_usbmode_value(controller),
            (pn_usbmode_known_mask() & (1u << controller)) ? "true" : "false");
    }
}

static uint64_t pn_usb_gate_faults;
struct PnUsbGateFault {
    uint32_t pc, address, value, width, writing, gate18, gate20, ready, missing;
};
static PnUsbGateFault pn_usb_gate_last;
extern "C" void pn_usb_pmu_fault(uint32_t address, uint32_t value,
                                  uint32_t width, int writing, uint32_t missing) {
    ++pn_usb_gate_faults;
    ++bad_count;
    pn_usb_gate_last = {current_pc, address, value, width, unsigned(writing),
                        pmu.disable, pmu.disable2, pn_usb_pmu_ready_mask(), missing};
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"usb-pmu-gate-fault\",\"step\":%" PRIu64 ",\"pc\":%u,"
        "\"address\":%u,\"controller\":%u,\"value\":%u,\"width\":%u,\"write\":%s,"
        "\"gate18\":%u,\"gate20\":%u,\"ready28_mask\":%u,\"missing_mask\":%u,"
        "\"missing_mask_meaning\":\"1=power,2=core,4=bus\","
        "\"device_state_accessed\":false,\"read_value_valid\":false}\n",
        steps ? steps - 1 : 0, current_pc, address, (address >> 26) & 1u,
        value, width, writing ? "true" : "false", pmu.disable, pmu.disable2,
        pn_usb_pmu_ready_mask(), missing);
    fprintf(stderr, "USB PMU gate fault: pc=%08x address=%08x width=%u write=%d "
        "gate18=%08x gate20=%08x ready=%x missing=%x\n",
        current_pc, address, width, writing, pmu.disable, pmu.disable2,
        pn_usb_pmu_ready_mask(), missing);
    stop_reason = "usb-pmu-gate-fault";
    exiting = true;
    return_to_loop();
}

static void pn_print_usbmode_profile(FILE *out) {
    if (scheduler_rtc) fprintf(out, ",\"rtc_scheduler_epoch\":%u", rtc_epoch);
    fputs(",\"canonical_model_profile\":\"" PHOE_MODEL_PROFILE "\","
          "\"cp15_user_privilege_enforced\":true,\"uart_snapshot_supported\":" PHOE_UART_SNAPSHOT_JSON, out);
    fprintf(out,",\"%s_identity_profile\":{\"name\":\"%s\",\"asic_900a0000\":%u,\"user_hi_900a002c\":%u,\"user_lo_900a0028\":%u,\"physical_equivalence_claimed\":false}",
        pn_cm_identity_profile == PN_CX2_IDENTITY ? "cx2" : pn_cm_identity_profile == PN_CX_IDENTITY ? "cx" : "cm",
        asic_user_flags == 1 ? observed_model : pn_cm_identity_name(pn_cm_identity_profile),pn_cm_identity_asic(pn_cm_identity_profile),
        misc_read(0x900a002cu),misc_read(0x900a0028u));
    fputs(",\"device_models_modified\":true,\"device_model_profile\":\"usb-pmu-v3-pl022-v2\",\"device_model_scope\":\"USB v3 and PL022 v1 with full-word legacy PWM and exact scheduler-phase snapshot continuity\",\"device_model_limits\":[\"Legacy USB registers other than USBMODE still share one B0/B4 state object\",\"Host HCHalted behavior is not implemented\",\"Ready follows the power request with zero modeled delay; physical timing is unverified\",\"Host USB link events, DMA, IRQ, EPFLUSH and RST timing are not newly gated or modeled\",\"Cold-reset gate defaults remain those of the pinned upstream model, not verified hardware defaults\",\"The PMU gate guard applies only to legacy CX/CM family controllers, not CX II or classic Nspire\",\"Only exact 32-bit reads at B00001A8/B40001A8 pass through closed gates; physical MODE gate behavior is unmodeled\",\"MODE passthrough is required by an observed stock idle query; no always-on domain or physical accessibility is asserted\",\"PL022 frames complete atomically with zero model delay; no physical timing, pins or panel response is verified\",\"Non-loopback RX tokens return explicit unmodeled zero on pop; never a panel ID or ACK\",\"ASIC 900A0004 models only bit800; other bits retain upstream unmodeled zero/ignored semantics\",\"ASIC bit800 resets closed as a conservative MODEL assumption; physical reset value is unknown\",\"Legacy snapshots lack SSP/ASIC gate state and remain unknown until an actual model reset\",\"Only aligned word SSP/ASIC accesses are modeled; narrow accesses stop explicitly\",\"Slave/external clock, TI/Microwire, timeout/IRQ delivery and DMA engine paths are unsupported and stop\",\"PWM stores the complete actual CPU word; significant physical register bits, luminance and electrical timing are not verified\",\"PWM reset zero is an inherited MODEL assumption, never an actual guest word write\",\"Snapshots through PN0004 carry only the old low byte; full PWM remains unknown until an actual word write or a real model reset\",\"Unknown full-word PWM reads stop; manufacturer defaults never reconstruct missing high bits\",\"Only aligned word accesses to 900F0020 are modeled; narrow PWM accesses stop before APB word wrappers\",\"ASIC 900A0008 still inherits upstream any-write immediate EVENT_RESET; this does not prove watchdog countdown\",\"Snapshots through PN0004 have unknown scheduler phase and are observe-only; ordinary execution stops\",\"Elapsed/timed-input time is relative to this execution segment; only a true model reset zeros scheduler phase\"]", out);
    if (pn_cm_identity_profile == PN_CX_IDENTITY) {
        const pn_cx_led_state *led = pn_observe_cx_led();
        fprintf(out, ",\"cx_led\":{\"command\":%u,\"write_enabled\":%s}",
                led->command, led->enabled ? "true" : "false");
    }
    fprintf(out, ",\"snapshot_write_version\":%u,"
        "\"usbmode\":[{\"base\":2952790016,\"value\":%u,\"known\":%s},"
        "{\"base\":3019898880,\"value\":%u,\"known\":%s}],"
        "\"usb_pmu\":{\"applies\":%s,\"gate18\":%u,\"gate20\":%u,"
        "\"derived_ready_mask\":%u,\"zero_delay_response_model\":true,"
        "\"physical_ready_timing_verified\":false,\"fault_count\":%" PRIu64 ","
        "\"missing_mask_meaning\":\"1=power,2=core,4=bus\",\"controllers\":[",
        (pn_cm_identity_profile == PN_CX_IDENTITY ? PN_CX_LED_SNAPSHOT_VER : PN_CM_IDENTITY_SNAPSHOT_VER),
        pn_usbmode_value(0), (pn_usbmode_known_mask() & 1) ? "true" : "false",
        pn_usbmode_value(1), (pn_usbmode_known_mask() & 2) ? "true" : "false",
        pn_usb_pmu_applies() ? "true" : "false", pmu.disable, pmu.disable2,
        pn_usb_pmu_ready_mask(), pn_usb_gate_faults);
    for (unsigned port = 0; port < 2; ++port) {
        fprintf(out, "%s{\"base\":%u,\"power_requested\":%s,\"ready\":%s,"
            "\"core_enabled\":%s,\"bus_enabled\":%s,\"missing_mask\":%u}",
            port ? "," : "", 0xb0000000u + (port << 26),
            (pmu.disable2 & (4u << port)) ? "false" : "true",
            (pn_usb_pmu_ready_mask() & (4u << port)) ? "true" : "false",
            (pmu.disable2 & (0x400u << port)) ? "false" : "true",
            (pmu.disable & (0x20u << port)) ? "false" : "true",
            pn_usb_pmu_missing(port));
    }
    fputs("],\"last_fault\":", out);
    if (!pn_usb_gate_faults) fputs("null", out);
    else fprintf(out, "{\"pc\":%u,\"address\":%u,\"value\":%u,\"width\":%u,"
        "\"write\":%s,\"gate18\":%u,\"gate20\":%u,\"ready28_mask\":%u,"
        "\"missing_mask\":%u,\"device_state_accessed\":false,\"read_value_valid\":false}",
        pn_usb_gate_last.pc, pn_usb_gate_last.address, pn_usb_gate_last.value,
        pn_usb_gate_last.width, pn_usb_gate_last.writing ? "true" : "false",
        pn_usb_gate_last.gate18, pn_usb_gate_last.gate20, pn_usb_gate_last.ready,
        pn_usb_gate_last.missing);

    fprintf(out, ",\"unmodeled_gated_mode_reads\":{\"count\":%" PRIu64 ","
        "\"by_controller\":[%" PRIu64 ",%" PRIu64 "],\"trace_count\":%" PRIu64 ","
        "\"trace_limit\":16,\"only_exact_word_read_B00001A8_B40001A8\":true,"
        "\"physical_accessibility_verified\":false,\"gate_behavior_unmodeled\":true}",
        pn_gated_mode_reads, pn_gated_mode_reads_by_controller[0],
        pn_gated_mode_reads_by_controller[1], pn_gated_mode_trace_count);
    fputs("}", out);
    pn_print_pl022(out);
    pn_print_pwm(out);
    pn_print_phase(out);
}

static void print_registers(FILE *out) {
    fputs("[", out);
    for (int i = 0; i < 16; ++i) fprintf(out, "%s%u", i ? "," : "", arm.reg[i]);
    fputs("]", out);
}

// Unlike a rendered PPM this captures the two actual display planes separately.
// Use the latched address. The queued base can refer to the next frame.
static bool save_lcd_state(const char *path) {
    const auto &d = *pn_observe_lcd();
    FILE *out = fopen(path, "wb");
    if (!out) return false;
    fprintf(out, "{\"timing\":[%u,%u,%u,%u],\"control\":%u,\"upbase\":%u,\"active\":%u,"
                 "\"cursor\":{\"control\":%u,\"config\":%u,\"xy\":%u,\"clip\":%u,"
                 "\"palette\":[%u,%u],\"tile\":\"",
            d.timing[0], d.timing[1], d.timing[2], d.timing[3], d.control, d.upbase,
            d.framebuffer, d.cursor_control, d.cursor_config, d.cursor_xy, d.cursor_clip,
            d.cursor_palette[0], d.cursor_palette[1]);
    if ((d.cursor_control & 1u) && !(d.cursor_config & 1u)) {
        unsigned offset = ((d.cursor_control >> 4) & 3u) * 256;
        for (unsigned i = 0; i < 256; ++i)
            fprintf(out, "%02x", (unsigned)d.cursor_ram[offset + i]);
    }
    fputs("\"}}\n", out);
    bool ok = !ferror(out);
    return !fclose(out) && ok;
}

static bool write_frame(const std::string &path) {
    std::vector<uint16_t> pixels(320 * 240);
    lcd_cx_draw_frame(pixels.data());
    FILE *out = fopen(path.c_str(), "wb");
    if (!out) return false;
    bool success = fputs("P6\n320 240\n255\n", out) >= 0;
    for (uint16_t pixel : pixels) {
        uint8_t rgb[3] = {uint8_t(((pixel >> 11) & 31) * 255 / 31), uint8_t(((pixel >> 5) & 63) * 255 / 63), uint8_t((pixel & 31) * 255 / 31)};
        if (fwrite(rgb, 1, 3, out) != 3) { success = false; break; }
    }
    if (fclose(out)) success = false;
    return success;
}

// These files are observations at one actual scheduler instant. Serialization
// takes host time but performs no emulated input, MMIO, clock update or resume.
// Publish JSON last, so a host-side inspector never sees a partial checkpoint.
static bool save_observation(const std::string &prefix, uint64_t requested,
                             uint64_t now, bool checkpoint) {
    const std::string frame = prefix + ".ppm", metadata = prefix + ".json";
    if (!write_frame(frame + ".part") || rename((frame + ".part").c_str(), frame.c_str())) return false;
    if (checkpoint) {
        const std::string snapshot = prefix + ".snp", ram = prefix + ".ram.bin";
        if (!emu_suspend((snapshot + ".part").c_str()) ||
                rename((snapshot + ".part").c_str(), snapshot.c_str())) return false;
        FILE *out = fopen((ram + ".part").c_str(), "wb");
        if (!out) return false;
        const size_t bytes = mem_areas[1].size;
        bool success = fwrite(mem_areas[1].ptr, 1, bytes, out) == bytes;
        if (fclose(out)) success = false;
        if (!success || rename((ram + ".part").c_str(), ram.c_str())) return false;
    }
    FILE *out = fopen((metadata + ".part").c_str(), "w");
    if (!out) return false;
    fprintf(out, "{\"model\":\"%s\",", observed_model);
    fprintf(out, "\"schema\":\"phoeNirvana-continuous-observation-v1\",\"checkpoint\":%s,\"requested_ns\":%" PRIu64 ",\"applied_ns\":%" PRIu64 ",\"guest_elapsed_ns\":%" PRIu64 ",\"instructions\":%" PRIu64 ",\"mmio_accesses\":%" PRIu64 ",\"unsupported_accesses\":%" PRIu64 ",\"pc\":%u,\"cpsr\":%u,\"ram_mib\":%u,\"sram_bytes\":%u,\"halted_exception\":%d,\"fault_state\":{\"address\":%u,\"data_status\":%u,\"instruction_status\":%u},\"exception_vector_order\":[\"reset\",\"undefined\",\"swi\",\"prefetch_abort\",\"data_abort\",\"reserved\",\"irq\",\"fiq\"],\"exception_counts\":[",
            checkpoint ? "true" : "false", requested, now, now, steps, io_count, bad_count, arm.reg[15], get_cpsr(),
            unsigned(mem_areas[1].size / (1024 * 1024)), unsigned(mem_areas[2].size), halted_exception,
            arm.fault_address, arm.data_fault_status, arm.instruction_fault_status);
    for (int i = 0; i < 8; ++i) fprintf(out, "%s%" PRIu64, i ? "," : "", exception_counts[i]);
    fputs("],\"scheduler_event_counts\":[", out);
    for (int i = 0; i < SCHED_NUM_ITEMS; ++i) fprintf(out, "%s%" PRIu64, i ? "," : "", scheduler_event_counts[i]);
    fprintf(out, "],\"scheduler_resets\":%" PRIu64 ",\"machine_resets\":%" PRIu64 ",\"scheduler_observed_active_highwater\":%u,\"lcd_control\":%u,\"registers\":",
            scheduler_resets, machine_resets, scheduler_active_highwater, pn_observe_lcd()->control);
    print_registers(out);
    if (pn_cm_identity_profile == PN_CX_IDENTITY || pn_cm_identity_profile == PN_CX2_IDENTITY) fprintf(out, ",\"features\":%u", features);
    pn_print_usbmode_profile(out);
    fputs("}\n", out);
    bool success = !ferror(out);
    if (fclose(out)) success = false;
    return success && !rename((metadata + ".part").c_str(), metadata.c_str());
}

static void poll_observations(uint64_t now) {
    for (unsigned kind = 0; kind < 2; ++kind) {
        auto &events = kind ? frame_events : sample_events;
        const auto &directory = kind ? frame_directory : sample_directory;
        for (size_t i = 0; i < events.size(); ++i) {
            auto &event = events[i];
            if (event.applied || now < event.at) continue;
            char name[64];
            snprintf(name, sizeof name, "%s-%03zu", kind ? "frame" : "sample", i);
            const std::string prefix = directory + "/" + name;
            if (!save_observation(prefix, event.at, now, !kind)) {
                fprintf(stderr, "Continuous observation failed: %s\n", prefix.c_str());
                stop_reason = "observation-write-failed"; exiting = true; return;
            }
            event.applied = true; event.applied_ns = now;
            if (trace_file) fprintf(trace_file, "{\"kind\":\"%s\",\"index\":%zu,\"requested_ns\":%" PRIu64 ",\"applied_ns\":%" PRIu64 ",\"step\":%" PRIu64 "}\n",
                    kind ? "observed-frame" : "observed-sample", i, event.at, now, steps);
        }
    }
}

extern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {
    if ((steps & 0xffff) == 0 && wall_expired()) return false;
    for (auto &key : key_events) if (!key.applied && steps >= key.at) {
        keypad_set_key(key.row, key.col, key.pressed);
        key.applied = true;
        if (trace_file) fprintf(trace_file, "{\"kind\":\"key-event\",\"step\":%" PRIu64 ",\"row\":%d,\"col\":%d,\"pressed\":%s}\n",
                steps, key.row, key.col, key.pressed ? "true" : "false");
    }
    for (auto &touch : touch_events) if (!touch.applied && steps >= touch.at) {
        touchpad_set_state(touch.x, touch.y, touch.contact, touch.down);
        touch.applied = true;
        if (trace_file) fprintf(trace_file, "{\"kind\":\"touch-event\",\"step\":%" PRIu64 ",\"x\":%.9g,\"y\":%.9g,\"contact\":%s,\"down\":%s}\n",
                steps, double(touch.x), double(touch.y), touch.contact ? "true" : "false", touch.down ? "true" : "false");
    }
    for (auto &event : usb_resets) if (!event.applied && steps >= event.at) {
        usb_reenumerate(event, false);
    }
    if (!timed_usb_after && steps >= usb_after) usb_queue_actions();
    if (send_os_path && !send_os_started && steps >= send_os_after) {
        send_os_started = true;
        usblink_queue_send_os(send_os_path, usb_progress, nullptr);
        fprintf(stderr, "Queued OS transfer at instruction %" PRIu64 "\n", steps);
    }
    if (have_redirect && !redirected && pc == redirect_from) {
        redirected = true;
        arm.reg[15] = redirect_to & ~1u;
        arm.cpsr_low28 = (arm.cpsr_low28 & ~0x20u) | ((redirect_to & 1) ? 0x20 : 0);
        if (trace_file) fprintf(trace_file, "{\"kind\":\"injected-pc-redirection\",\"step\":%" PRIu64 ",\"from\":%u,\"to\":%u}\n", steps, pc, redirect_to);
        return false;
    }
    if (steps >= step_limit || (have_stop_pc && pc == stop_pc)) {
        stop_reason = steps >= step_limit ? "instruction-limit" : "stop-pc";
        exiting = true;
        return false;
    }
    current_pc = pc;
    const bool trace_instruction = trace_file && steps >= trace_start && steps - trace_start < trace_limit;
    const bool watched = std::any_of(pc_watches.begin(), pc_watches.end(),
            [pc](const PcWatch &watch) { return pc == watch.address; });
    if (record_instruction_tail || trace_instruction || watched) {
        TraceState &t = tail[steps % 256];
        t.step = steps; t.pc = pc; t.insn = insn; t.width = width;
        t.cpsr = get_cpsr(); t.control = arm.control; t.ttbr = arm.translation_table_base;
        memcpy(t.regs, arm.reg, sizeof(t.regs));
        if (trace_instruction) print_instruction(trace_file, "instruction", t);
        for (auto &watch : pc_watches) if (pc == watch.address) {
            ++watch.hits;
            if (trace_file && watch.hits <= pc_watch_limit)
                print_instruction(trace_file, "pc-watch", t, watch.hits);
        }
    }
    ++steps;
    return true;
}

extern "C" void pn_memory_read(uint32_t address, uint32_t value, uint32_t width) {
    if (!trace_file || watches.empty()) return;
    uint32_t physical = (arm.control & 1) ? mmu_translate(address, false, nullptr, nullptr) : address;
    for (const auto &w : watches) if (physical >= w.address && physical - w.address < w.size) {
        fprintf(trace_file, "{\"kind\":\"memory-read\",\"step\":%" PRIu64 ",\"pc\":%u,\"virtual_address\":%u,\"physical_address\":%u,\"value\":%u,\"width\":%u}\n",
            steps ? steps - 1 : 0, current_pc, address, physical, value, width);
        break;
    }
}

extern "C" void pn_io(uint32_t addr, uint32_t value, uint32_t width, int writing) {
    ++io_count;
    if (writing) ++io_writes_by_region[addr >> 16];
    else ++io_reads_by_region[addr >> 16];
    if (trace_file && io_count <= io_trace_limit) fprintf(trace_file, "{\"kind\":\"mmio\",\"step\":%" PRIu64 ",\"pc\":%u,\"address\":%u,\"value\":%u,\"width\":%u,\"write\":%s}\n",
                            steps ? steps - 1 : 0, current_pc, addr, value, width, writing ? "true" : "false");
}

extern "C" void pn_bad_access(uint32_t addr, uint32_t value, uint32_t width, int writing) {
    ++bad_count;
    if (trace_file) fprintf(trace_file, "{\"kind\":\"bad-access\",\"step\":%" PRIu64 ",\"pc\":%u,\"address\":%u,\"value\":%u,\"width\":%u,\"write\":%s}\n",
                            steps ? steps - 1 : 0, current_pc, addr, value, width, writing ? "true" : "false");
    if (stop_on_bad) {
        exiting = true;
        stop_reason = "bad-access";
    }
}

void gui_do_stuff(bool) { usb_descriptor_poll(); poll_timed_inputs(); wall_expired(); }
void do_stuff(int) {}
void gui_debug_vprintf(const char *fmt, va_list ap) { vfprintf(stderr, fmt, ap); }
void gui_debug_printf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); gui_debug_vprintf(fmt, ap); va_end(ap);
}
void gui_status_printf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); gui_debug_vprintf(fmt, ap); va_end(ap); fputc('\n', stderr);
}
void gui_perror(const char *msg) { fprintf(stderr, "%s: %s\n", msg, strerror(errno)); }
void gui_debugger_entered_or_left(bool entered) {
    if (entered) { debugger_seen = true; exiting = true; stop_reason = "emulator-debugger"; }
}
void gui_debugger_request_input(debug_input_cb callback) { if (callback) callback("c"); }
void gui_putchar(char c) { fputc(c, stderr); }
int gui_getchar() { return -1; }
void gui_set_busy(bool) {}
void gui_show_speed(double) {}
void gui_usblink_changed(bool) {}
void throttle_timer_off() {}
void throttle_timer_on() {}
void throttle_timer_wait(unsigned int) {}

static uint32_t number(const char *s) {
    char *end;
    errno = 0;
    unsigned long long n = strtoull(s, &end, 0);
    if (errno || *end || n > UINT32_MAX) {
        fprintf(stderr, "Invalid uint32: %s\n", s); exit(2);
    }
    return uint32_t(n);
}
static uint64_t count_number(const char *s) {
    char *end;
    errno = 0;
    unsigned long long n = strtoull(s, &end, 0);
    if (errno || !*s || *end || *s == '-') { fprintf(stderr, "Invalid instruction count: %s\n", s); exit(2); }
    return n;
}
static uint64_t microseconds_number(const char *s) {
    uint64_t value = count_number(s);
    if (value > UINT64_MAX / 1000) { fprintf(stderr, "Guest time is too large\n"); exit(2); }
    return value * 1000;
}
struct Load { uint32_t address; std::string path; };
struct Store { uint32_t address, value; };
struct Dump { uint32_t address, size; std::string path; };

static bool load_file(uint32_t address, const std::string &path) {
    FILE *f = fopen(path.c_str(), "rb");
    if (!f) { perror(path.c_str()); return false; }
    fseek(f, 0, SEEK_END); long size = ftell(f); rewind(f);
    void *p = size >= 0 && size <= UINT32_MAX ? phys_mem_ptr(address, uint32_t(size)) : nullptr;
    if (!p) { fprintf(stderr, "File does not fit target memory: 0x%08x %s (%ld bytes)\n", address, path.c_str(), size); fclose(f); return false; }
    bool ok = fread(p, 1, size_t(size), f) == size_t(size);
    fclose(f);
    return ok;
}

static void help() {
    puts("phoe-harness: Firebird interpreter with explicit USB/PMU gate validation profile\n"
         "  --model cm|cm-cas|cx|cx-cas|cx2|cx2-cas|cx2-t\n"
         "  --cm-identity-profile baseline-cm-cas|observed-cm-cas-20261205 (cm-cas only)\n"
         "  --payload FILE       raw decrypted code/data\n"
         "  --load-address N     default 0x10000000\n"
         "  --entry N            default load-address; bit 0 selects Thumb\n"
         "  --load ADDRESS FILE  extra RAM/ROM input, repeatable\n"
         "  --reg INDEX VALUE    initial register, repeatable (PC uses --entry)\n"
         "  --set32 ADDRESS N    initial memory word, repeatable\n"
         "  --boot1 FILE         optional actual BootROM; otherwise ROM is 0xff\n"
         "  --flash FILE         optional actual raw NAND; otherwise erased NAND\n"
         "  --cx-asic N          CX silicon word observed at 0x900a0000 (default 0x101)\n"
         "  --nand-read-id N     first-generation READID bytes in bus order (e.g. 0x98a18015)\n"
         "  --features N         explicit hardware feature bits (default CM 0x05, CX 0x185)\n"
         "  --preload-osloader FILE   CX II OS Loader for block 8\n"
        "  --create-flash FILE  create Firebird NAND, then exit\n"
         "  --manuf FILE         manufacturing data for --create-flash\n"
         "  --preload-bootloader FILE  signed bootloader/boot2 .img container\n"
         "  --preload-os FILE    installer .img on CX II, OS .img on CX/CM\n"
         "  --preload-diags FILE diagnostics preload (optional)\n"
         "  --snapshot-in FILE   resume a Firebird state; model/RAM must match\n"
         "  --snapshot-out FILE  save state after halt (requires real ROM/NAND paths)\n"
         "  --save-flash FILE    write modified NAND to a new file after halt\n"
         "  --lcd-state FILE     export latched scanout and active 32x32 cursor as JSON\n"
         "  --frame FILE         render original LCD model as a 320x240 PPM\n"
         "  --send-os FILE       queue a simulated USB OS transfer\n"
         "  --send-os-after N    instruction count before queueing transfer\n"
         "  --send-file LOCAL REMOTE  upload through real simulated USB, repeatable\n"
         "  --get-file REMOTE LOCAL  download through original USB protocol, repeatable\n"
         "  --usb-list REMOTE    list remote directory through original USB protocol\n"
         "  --usb-delete REMOTE  delete a remote file through original USB protocol\n"
         "  --mkdir REMOTE       create folder through simulated USB, repeatable\n"
         "  --usb-after N        instruction count before file/folder queue, default 0\n"
         "  --usb-after-us US    queue file/folder actions at observed guest time\n"
         "  --stop-after-usb     stop after all file/folder actions finish\n"
         "  --usb-reset-at N     cancel host queue and re-enumerate via original bus reset\n"
         "  --usb-reset-at-us US cancel/re-enumerate at observed guest time\n"
         "  --usb-protocol nnse  speak NNSE over the old TDI controller (host only)\n"
         "  --usb-descriptors    GET_DESCRIPTOR device/configuration/strings over TDI\n"
         "  --key-at N ROW COL STATE  keypad event at instruction N, STATE=0/1, repeatable\n"
         "  --key-at-us US ROW COL STATE  original keypad input at guest time (10ms polling)\n"
         "  --max-guest-us US    halt after observed scheduler time, including CPU wait\n"
         "  --observe-only      restore snapshot and export state without a guest fetch\n"
         "  --sample-at-us US    observe RAM/frame/checkpoint at guest time, repeatable\n"
         "  --sample-dir DIR     existing output directory for sample-NNN files\n"
         "  --frame-at-us US     observe an LCD frame at guest time, repeatable\n"
         "  --frame-dir DIR      existing output directory for frame-NNN files\n"
         "  --touch-at N X Y CONTACT DOWN  original touchpad input; X/Y=0..1, flags=0/1\n"
         "  --touch-at-us US X Y CONTACT DOWN  touchpad input at observed guest time\n"
         "  --rtc-epoch N        run the RTC from scheduler seconds, starting at N\n"
         "  --max-wall-seconds N stop after this wall time, including sleeping CPU\n"
         "  --max-instructions N default 1000000\n"
         "  --trace FILE         JSONL instructions and physical MMIO\n"
         "  --trace-limit N      instruction trace limit, default 100000\n"
         "  --stock-jit            speed up stock Boot1 / OS captures, disables instruction history\n"
         "  --no-instruction-tail  omit the 256-instruction register ring (observation only)\n"
         "  --trace-start N      first instruction index to log, default 0\n"
         "  --io-trace-limit N   MMIO records to keep, default 200000; bad-access always logged\n"
         "  --watch-read ADDRESS SIZE  log reads from a physical memory range\n"
         "  --watch-pc ADDRESS   record registers before this PC, repeatable\n"
         "  --watch-pc-limit N   max records per watched PC, default 1000; counts remain exact\n"
         "  --redirect-pc FROM TO  one-shot diagnostic PC redirection, recorded\n"
         "  --stop-pc N          stop before executing this PC\n"
         "  --stop-on-bad        stop after first unsupported physical access\n"
         "  --stop-on-fault      stop before vectoring undefined/prefetch/data abort\n"
         "  --summary FILE       JSON final state\n"
         "  --dump ADDRESS SIZE FILE  physical memory after stop, repeatable\n"
         "Bare payload mode starts SVC, IRQ/FIQ masked, MMU/cache off. It does\n"
         "not reproduce real Boot2 state or supply missing ROM keys.");
}

int main(int argc, char **argv) {
    const char *model = nullptr, *payload = nullptr, *boot1 = nullptr, *flash = nullptr, *trace_path = nullptr, *summary_path = nullptr;
    const char *create_flash = nullptr, *preload[4] = {}, *osloader = nullptr;
    bool stock_jit = false;
    const char *snapshot_in = nullptr, *snapshot_out = nullptr, *save_flash = nullptr;
    const char *frame_path = nullptr, *lcd_path = nullptr;
    const char *identity_profile = nullptr;
    uint32_t base = 0x10000000, entry = 0, ram_mib = 0;
    bool have_entry = false;
    uint32_t custom_features = 0;
    bool have_cx_asic = false;
    const char *read_id = nullptr;
    bool have_features = false;
    std::vector<Load> loads;
    std::vector<Store> stores, registers;
    std::vector<Dump> dumps;
    for (int i = 1; i < argc; ++i) {
        std::string arg(argv[i]);
        auto next = [&]() -> const char * { if (++i >= argc) { fprintf(stderr, "Missing value for %s\n", arg.c_str()); exit(2); } return argv[i]; };
        if (arg == "--help") { help(); return 0; }
        else if (arg == "--model") model = next();
        else if (arg == "--cm-identity-profile") {
            if(identity_profile) { fprintf(stderr,"Duplicate identity profile\n"); return 2; }
            identity_profile=next();
        }
        else if (arg == "--payload") payload = next();
        else if (arg == "--load-address") base = number(next());
        else if (arg == "--entry") { entry = number(next()); have_entry = true; }
        else if (arg == "--boot1") boot1 = next();
        else if (arg == "--flash") flash = next();
        else if (arg == "--create-flash") create_flash = next();
        else if (arg == "--manuf") preload[0] = next();
        else if (arg == "--preload-bootloader") preload[1] = next();
        else if (arg == "--preload-diags") preload[2] = next();
        else if (arg == "--preload-os") preload[3] = next();
        else if (arg == "--preload-osloader") osloader = next();
        else if (arg == "--snapshot-in") snapshot_in = next();
        else if (arg == "--snapshot-out") snapshot_out = next();
        else if (arg == "--save-flash") save_flash = next();
        else if (arg == "--frame") frame_path = next();
        else if (arg == "--lcd-state") lcd_path = next();
        else if (arg == "--send-os") send_os_path = next();
        else if (arg == "--send-os-after") send_os_after = count_number(next());
        else if (arg == "--send-file") { std::string local(next()), remote(next()); usb_actions.push_back({USB_PUT, local, remote, -2, false, {}}); }
        else if (arg == "--get-file") { std::string remote(next()), local(next()); usb_actions.push_back({USB_GET, local, remote, -2, false, {}}); }
        else if (arg == "--mkdir") usb_actions.push_back({USB_MKDIR, "", next(), -2, false, {}});
        else if (arg == "--usb-list") usb_actions.push_back({USB_DIRLIST, "", next(), -2, false, {}});
        else if (arg == "--usb-descriptors") usb_descriptors_requested = true;
        else if (arg == "--usb-delete") usb_actions.push_back({USB_DELETE, "", next(), -2, false, {}});
        else if (arg == "--usb-reset-at") usb_resets.push_back({count_number(next()), false});
        else if (arg == "--usb-reset-at-us") timed_usb_resets.push_back({microseconds_number(next()), false});
        else if (arg == "--usb-protocol") {
            std::string protocol(next());
            if (protocol != "nnse" && protocol != "native") { fprintf(stderr, "USB protocol must be native or nnse\n"); return 2; }
            nnse_on_legacy = protocol == "nnse";
        }
        else if (arg == "--usb-after") { usb_after = count_number(next()); timed_usb_after = false; }
        else if (arg == "--usb-after-us") { usb_after = microseconds_number(next()); timed_usb_after = true; }
        else if (arg == "--stop-after-usb") stop_after_usb = true;
        else if (arg == "--stop-on-fault") stop_on_fault = true;
        else if (arg == "--observe-only") observe_only = true;
        else if (arg == "--sample-at-us") sample_events.push_back({microseconds_number(next()), 0, false});
        else if (arg == "--sample-dir") sample_directory = next();
        else if (arg == "--frame-at-us") frame_events.push_back({microseconds_number(next()), 0, false});
        else if (arg == "--frame-dir") frame_directory = next();
        else if (arg == "--max-guest-us") guest_time_limit_ns = microseconds_number(next());
        else if (arg == "--key-at-us") {
            uint64_t at = microseconds_number(next());
            uint32_t row = number(next()), col = number(next()), pressed = number(next());
            if (row >= KEYPAD_ROWS || col >= KEYPAD_COLS || pressed > 1) { fprintf(stderr, "Invalid timed keypad event\n"); return 2; }
            timed_key_events.push_back({at, int(row), int(col), bool(pressed), false});
        }
        else if (arg == "--stock-jit") stock_jit = true;
        else if (arg == "--no-instruction-tail") record_instruction_tail = false;
        else if (arg == "--rtc-epoch") { scheduler_rtc = true; rtc_epoch = number(next()); }
        else if (arg == "--max-wall-seconds") wall_seconds = count_number(next());
        else if (arg == "--key-at") { uint64_t at = count_number(next()); uint32_t row = number(next()), col = number(next()), pressed = number(next());
            if (row >= KEYPAD_ROWS || col >= KEYPAD_COLS || pressed > 1) { fprintf(stderr, "Invalid keypad row, column or state\n"); return 2; }
            key_events.push_back({at, int(row), int(col), bool(pressed), false});
        }
        else if (arg == "--touch-at" || arg == "--touch-at-us") {
            const bool timed = arg == "--touch-at-us";
            uint64_t at = timed ? microseconds_number(next()) : count_number(next());
            auto coordinate = [&]() -> float {
                const char *value = next(); char *end = nullptr;
                float parsed = std::strtof(value, &end);
                if (end == value || *end || !std::isfinite(parsed) || parsed < 0 || parsed > 1) {
                    fprintf(stderr, "Touchpad coordinates must be finite numbers from 0 to 1\n"); exit(2);
                }
                return parsed;
            };
            float x = coordinate(), y = coordinate();
            uint32_t contact = number(next()), down = number(next());
            if (contact > 1 || down > 1) { fprintf(stderr, "Touchpad flags must be 0 or 1\n"); return 2; }
            (timed ? timed_touch_events : touch_events).push_back({at, x, y, bool(contact), bool(down), false});
        }
        else if (arg == "--trace") trace_path = next();
        else if (arg == "--summary") summary_path = next();
        else if (arg == "--max-instructions") step_limit = count_number(next());
        else if (arg == "--trace-limit") trace_limit = number(next());
        else if (arg == "--trace-start") trace_start = number(next());
        else if (arg == "--io-trace-limit") io_trace_limit = number(next());
        else if (arg == "--nand-read-id") read_id = next();
        else if (arg == "--cx-asic") { pn_cx_asic = number(next()); have_cx_asic = true; }
        else if (arg == "--features") { custom_features = number(next()); have_features = true; }
        else if (arg == "--watch-read") { uint32_t a = number(next()), s = number(next()); watches.push_back({a, s}); }
        else if (arg == "--watch-pc") { uint32_t a = number(next());
            if (a & 1) { fprintf(stderr, "--watch-pc requires an actual aligned instruction address\n"); return 2; }
            if (std::none_of(pc_watches.begin(), pc_watches.end(), [a](const PcWatch &w) { return w.address == a; }))
                pc_watches.push_back({a, 0});
        }
        else if (arg == "--watch-pc-limit") pc_watch_limit = count_number(next());
        else if (arg == "--redirect-pc") { redirect_from = number(next()); redirect_to = number(next()); have_redirect = true; }
        else if (arg == "--stop-pc") { stop_pc = number(next()); have_stop_pc = true; }
        else if (arg == "--stop-on-bad") stop_on_bad = true;
        else if (arg == "--load") { uint32_t a = number(next()); loads.push_back({a, next()}); }
        else if (arg == "--reg") { uint32_t a = number(next()), v = number(next()); if (a > 14) return 2; registers.push_back({a, v}); }
        else if (arg == "--set32") { uint32_t a = number(next()), v = number(next()); stores.push_back({a, v}); }
        else if (arg == "--dump") { uint32_t a = number(next()), s = number(next()); dumps.push_back({a, s, next()}); }
        else { fprintf(stderr, "Unknown argument %s\n", argv[i]); return 2; }
    }
    if (!model || (!payload && loads.empty() && !boot1 && !create_flash && !snapshot_in)) { help(); return 2; }
    const bool cx = !strcmp(model, "cx") || !strcmp(model, "cx-cas");
    const bool cx2 = !strcmp(model, "cx2") || !strcmp(model, "cx2-cas") || !strcmp(model, "cx2-t");
    if (have_cx_asic && (!cx || (pn_cx_asic & 0xffffffu) != 0x101u)) {
        fprintf(stderr, "Expected a first-generation CX silicon word and --model cx\n");
        return 2;
    }
    if (read_id) {
        if (cx2) { fprintf(stderr, "Parallel NAND READID requires CM or first-generation CX\n"); return 2; }
        nand_set_read_id(number(read_id));
    }
    if (cx2 && !identity_profile) pn_cm_identity_profile = PN_CX2_IDENTITY;
    else if (cx && !identity_profile) pn_cm_identity_profile = PN_CX_IDENTITY;
    else if (!strcmp(model, "cm") && !identity_profile) pn_cm_identity_profile = PN_CM_NONCAS;
    else if (!strcmp(model, "cm-cas") && identity_profile) {
        if (!strcmp(identity_profile, "baseline-cm-cas")) pn_cm_identity_profile = PN_CM_IDENTITY_BASELINE;
        else if (!strcmp(identity_profile, "observed-cm-cas-20261205")) pn_cm_identity_profile = PN_CM_IDENTITY_OBSERVED;
        else { fprintf(stderr, "Unknown CM identity profile\n"); return 2; }
    } else {
        fprintf(stderr, "Only --model cm-cas requires --cm-identity-profile\n"); return 2;
    }
    observed_model = model;
    for (unsigned kind = 0; kind < 2; ++kind) {
        const auto &events = kind ? frame_events : sample_events;
        const auto &directory = kind ? frame_directory : sample_directory;
        if (events.empty()) continue;
        struct stat state;
        if (directory.empty() || stat(directory.c_str(), &state) || !S_ISDIR(state.st_mode) ||
                access(directory.c_str(), W_OK)) {
            fprintf(stderr, "Continuous observations need an existing writable output directory\n"); return 2;
        }
        for (size_t i = 0; i < events.size(); ++i) {
            char name[64]; snprintf(name, sizeof name, "%s-%03zu", kind ? "frame" : "sample", i);
            for (const char *suffix : {".json", ".snp", ".ram.bin", ".ppm"})
                if (!access((directory + "/" + name + suffix).c_str(), F_OK)) {
                    fprintf(stderr, "Continuous observations must not replace existing output files\n"); return 2;
                }
        }
    }
    if (!sample_events.empty() && !snapshot_in && (!boot1 || !flash)) {
        fprintf(stderr, "Continuous checkpoints require real ROM/NAND paths\n"); return 2;
    }
    if (observe_only && (!snapshot_in || payload || !loads.empty() || !stores.empty() || !registers.empty() || have_entry)) {
        fprintf(stderr, "--observe-only requires an unmodified --snapshot-in\n"); return 2;
    }
    for (const auto &action : usb_actions) if (action.remote.empty() || action.remote.size() > 240) {
        fprintf(stderr, "USB remote path must contain 1..240 bytes\n"); return 2;
    }
    if (snapshot_out && !snapshot_in && (!boot1 || !flash)) { fprintf(stderr, "Snapshots require --boot1 and --flash or --snapshot-in\n"); return 2; }
    if (!strcmp(model, "cx")) { product = 0x100; ram_mib = 64; asic_user_flags = 0; }
    else if (!strcmp(model, "cx-cas")) { product = 0x0F0; ram_mib = 64; asic_user_flags = 1; }
    else if (!strcmp(model, "cm")) { product = 0x120; ram_mib = 32; asic_user_flags = 2; }
    else if (!strcmp(model, "cm-cas")) { product = 0x110; ram_mib = 32; asic_user_flags = 3; }
    else if (!strcmp(model, "cx2")) { product = 0x1D0; ram_mib = 64; asic_user_flags = 0; }
    else if (!strcmp(model, "cx2-t")) { product = 0x1E0; ram_mib = 64; asic_user_flags = 2; }
    else if (!strcmp(model, "cx2-cas")) { product = 0x1C0; ram_mib = 64; asic_user_flags = 1; }
    else { fprintf(stderr, "Unknown model %s\n", model); return 2; }
    features = cx ? FEATURE_HWW : (cx2 ? 0 : FEATURE_CX);
    if (have_features) features = custom_features;
    if (osloader && (!cx2 || !create_flash)) {
        fprintf(stderr, "--preload-osloader requires CX II flash creation\n"); return 2;
    }
    if (create_flash) {
        if ((cx || cx2) && preload[0] && have_features) {
            fprintf(stderr, "CX --manuf supplies the hardware features, omit --features\n"); return 2;
        }
        uint8_t *bytes = nullptr;
        size_t size = 0;
        if (!flash_create_new(true, preload, product, features, ram_mib == 64, &bytes, &size, osloader)) {
            fprintf(stderr, "Firebird NAND creation failed\n"); free(bytes); return 2;
        }
        FILE *f = fopen(create_flash, "wb");
        if (!f || fwrite(bytes, 1, size, f) != size) {
            perror(create_flash); if (f) fclose(f); free(bytes); return 2;
        }
        fclose(f); free(bytes);
        printf("Created %zu-byte NAND: %s\n", size, create_flash);
        return 0;
    }
    do_translate = false;
    if (stock_jit) {
        if (!(snapshot_in || (boot1 && flash)) || payload || !loads.empty() || !stores.empty() ||
            !registers.empty() || observe_only) {
            fprintf(stderr, "--stock-jit requires a stock boot or snapshot without injected state\n");
            return 2;
        }
#ifdef NO_TRANSLATION
        fprintf(stderr, "This build has no JIT\n");
        return 2;
#else
        // emu_start initializes translation when restoring a snapshot.
        record_instruction_tail = false;
        do_translate = snapshot_in || translate_init();
        if (!do_translate) { fprintf(stderr, "JIT unavailable\n"); return 2; }
#endif
    }
    print_on_warn = true;
    debug_on_warn = false;
    std::string temporary_flash;
    long flash_bytes = 0;
    if (snapshot_in) {
        uint32_t expected_product = product;
        if (!emu_start(0, 0, snapshot_in)) { fprintf(stderr, "Failed to restore snapshot\n"); return 2; }
        if (!pn_identity_matches(pn_cm_identity_profile, product, asic_user_flags, mem_areas[1].size) ||
            (product & ~0xfu) != expected_product || mem_areas[1].size != ram_mib * 1024 * 1024 ||
            ((cx || cx2) && have_features && features != custom_features)) {
            fprintf(stderr, "Snapshot model, features or RAM differs from requested target\n"); return 2;
        }
        flash_bytes = nand.metrics.page_size * nand.metrics.num_pages;
    } else {
    if (!flash) {
        char name[] = "/tmp/phoe-nand-XXXXXX";
        int fd = mkstemp(name);
        if (fd < 0) { perror("mkstemp"); return 2; }
        temporary_flash = name;
        std::vector<unsigned char> erased(1024 * 1024, 0xff);
        for (int i = 0; i < 132; ++i) if (write(fd, erased.data(), erased.size()) != (ssize_t)erased.size()) { perror("write NAND"); close(fd); unlink(name); return 2; }
        close(fd);
        flash = temporary_flash.c_str();
    }
    FILE *flash_check = fopen(flash, "rb");
    if (!flash_check) { perror(flash); return 2; }
    fseek(flash_check, 0, SEEK_END); flash_bytes = ftell(flash_check); fclose(flash_check);
    if (flash_bytes != 132 * 1024 * 1024 && flash_bytes != 33 * 1024 * 1024) {
        fprintf(stderr, "Raw NAND must include OOB: 33 or 132 MiB; got %ld bytes\n", flash_bytes); return 2;
    }
    if (!nand_initialize(flash_bytes == 132 * 1024 * 1024, flash)) return 2;
    if (!temporary_flash.empty()) unlink(temporary_flash.c_str());
    else if (cx || cx2 || pn_cm_identity_profile == PN_CM_NONCAS) {
        const uint32_t expected_product = product;
        uint32_t size, detected;
        if (flash_bytes != 132 * 1024 * 1024 ||
            !flash_read_settings(&size, &product, &detected, &asic_user_flags) ||
            (product & ~0xfu) != expected_product ||
            !pn_identity_matches(pn_cm_identity_profile, product, asic_user_flags, size) ||
            (have_features && detected != custom_features)) {
            fprintf(stderr, "NAND does not match the requested board\n"); return 2;
        }
        features = detected;
    }
    if (!memory_initialize(ram_mib * 1024 * 1024)) return 2;
    addr_cache_init();
    cpu_reset();
    sched_reset();
    sched.items[SCHED_THROTTLE].clock = CLOCK_27M;
    sched.items[SCHED_THROTTLE].proc = io_timer_event;
    memory_reset();
    /* A direct first-generation RAM entry skips Boot1's SDRAM setup.
     * Use the same geometry as flash_create_new. A reset value of zero
     * otherwise reports just 4 MiB and puts the guard page inside OS code.
     * BootROM and snapshot boots own the controller state themselves. */
    if (!boot1 && !cx2 && have_entry && entry == 0x10000000u) {
        const uint32_t geometry = flash_default_sdram_config(ram_mib == 64) & 0x00FFFFFFu;
        memctl_cx_write_word(0x8FFF000Cu, geometry);
        memctl_cx_write_word(0x8FFF0004u, 0); // go
    }
    pn_phase_reset();
    memset(mem_areas[0].ptr, 0xff, mem_areas[0].size);
    for (uint32_t i = 0; i < mem_areas[0].size; i += 4) RAM_FLAGS(mem_areas[0].ptr + i) = RF_READ_ONLY;
    if (boot1 && !load_file(0, boot1)) return 2;
    if (boot1) emu_check_rom_dump();
    path_boot1 = boot1 ? boot1 : "";
    path_flash = flash;
    }
    if (payload && !load_file(base, payload)) return 2;
    for (const auto &l : loads) if (!load_file(l.address, l.path)) return 2;
    for (const auto &s : stores) {
        auto p = static_cast<uint32_t *>(phys_mem_ptr(s.address, 4));
        if (!p || s.address & 3) { fprintf(stderr, "Invalid --set32 address\n"); return 2; }
        *p = s.value;
    }
    if (!have_entry) {
        if (snapshot_in) entry = arm.reg[15] | ((arm.cpsr_low28 & 0x20) ? 1u : 0u);
        else entry = boot1 && !payload && loads.empty() ? 0 : base;
    }
    for (const auto &r : registers) arm.reg[r.address] = r.value;
    arm.reg[15] = entry & ~1u;
    if (entry & 1) arm.cpsr_low28 |= 0x20;
    if (trace_path) {
        trace_file = fopen(trace_path, "w");
        if (!trace_file) { perror(trace_path); return 2; }
        fprintf(trace_file, "{\"kind\":\"configuration\",\"model\":\"%s\",\"product\":%u,\"features\":%u,\"asic_user_flags\":%u,\"ram_mib\":%u,\"sram_bytes\":%u,\"nand_bytes\":%ld,\"entry\":%u,\"bootrom_supplied\":%s,\"nand_supplied\":%s,\"firebird_commit\":\"f75e590fd43365654ea2bbe6683f15b54e57abfb\",\"device_models_modified\":true,\"device_model_profile\":\"usb-pmu-v3-pl022-v2\",\"device_model_scope\":\"USB v3 and PL022 v1 with full-word legacy PWM and exact scheduler-phase snapshot continuity\",\"device_model_limits\":[\"Legacy USB registers other than USBMODE still share one B0/B4 state object\",\"Host HCHalted behavior is not implemented\",\"Ready follows the power request with zero modeled delay; physical timing is unverified\",\"Host USB link events, DMA, IRQ, EPFLUSH and RST timing are not newly gated or modeled\",\"Cold-reset gate defaults remain those of the pinned upstream model, not verified hardware defaults\",\"The PMU gate guard applies only to legacy CX/CM family controllers, not CX II or classic Nspire\",\"Only exact 32-bit reads at B00001A8/B40001A8 pass through closed gates; physical MODE gate behavior is unmodeled\",\"MODE passthrough is required by an observed stock idle query; no always-on domain or physical accessibility is asserted\",\"PL022 frames complete atomically with zero model delay; no physical timing, pins or panel response is verified\",\"Non-loopback RX tokens return explicit unmodeled zero on pop; never a panel ID or ACK\",\"ASIC 900A0004 models only bit800; other bits retain upstream unmodeled zero/ignored semantics\",\"ASIC bit800 resets closed as a conservative MODEL assumption; physical reset value is unknown\",\"Legacy snapshots lack SSP/ASIC gate state and remain unknown until an actual model reset\",\"Only aligned word SSP/ASIC accesses are modeled; narrow accesses stop explicitly\",\"Slave/external clock, TI/Microwire, timeout/IRQ delivery and DMA engine paths are unsupported and stop\",\"PWM stores the complete actual CPU word; significant physical register bits, luminance and electrical timing are not verified\",\"PWM reset zero is an inherited MODEL assumption, never an actual guest word write\",\"Snapshots through PN0004 carry only the old low byte; full PWM remains unknown until an actual word write or a real model reset\",\"Unknown full-word PWM reads stop; manufacturer defaults never reconstruct missing high bits\",\"Only aligned word accesses to 900F0020 are modeled; narrow PWM accesses stop before APB word wrappers\",\"ASIC 900A0008 still inherits upstream any-write immediate EVENT_RESET; this does not prove watchdog countdown\",\"Snapshots through PN0004 have unknown scheduler phase and are observe-only; ordinary execution stops\",\"Elapsed/timed-input time is relative to this execution segment; only a true model reset zeros scheduler phase\"],\"initial_state\":\"%s\"}\n",
                model, product, features, asic_user_flags, ram_mib, mem_areas[2].size, flash_bytes, entry, (boot1 || snapshot_in) ? "true" : "false", temporary_flash.empty() ? "true" : "false", snapshot_in ? "snapshot" : "synthetic-reset");
    }
    if(trace_file) fputs("{\"kind\":\"canonical-model-profile\",\"profile\":\"" PHOE_MODEL_PROFILE
        "\",\"cp15_user_privilege_enforced\":true,\"uart_snapshot_supported\":" PHOE_UART_SNAPSHOT_JSON "}\n", trace_file);
    if(trace_file) fprintf(trace_file,
        "{\"kind\":\"%s-identity-profile\",\"profile\":\"%s\",\"asic_900a0000\":%u,\"user_hi_900a002c\":%u,\"user_lo_900a0028\":%u,\"snapshot_version\":%u,\"physical_equivalence_claimed\":false}\n",
        pn_cm_identity_profile == PN_CX2_IDENTITY ? "cx2" : pn_cm_identity_profile == PN_CX_IDENTITY ? "cx" : "cm",
        asic_user_flags == 1 ? observed_model : pn_cm_identity_name(pn_cm_identity_profile),pn_cm_identity_asic(pn_cm_identity_profile),
        misc_read(0x900a002cu),misc_read(0x900a0028u),(pn_cm_identity_profile == PN_CX_IDENTITY ? PN_CX_LED_SNAPSHOT_VER : PN_CM_IDENTITY_SNAPSHOT_VER));
    stop_reason = "emulator-return";
    turbo_mode = true;
    execution_started = std::chrono::steady_clock::now();
    wall_deadline = execution_started + std::chrono::seconds(wall_seconds);
    if (pn_phase_known()) {
        if (!pn_phase_clock(&initial_phase_ticks,&initial_phase_ns)) { pn_phase_fault("invalid-initial-phase"); return 7; }
        initial_phase_cpu_hz=sched.clock_rates[CLOCK_CPU];
    }
    observing = true;
    if (observe_only) stop_reason = "observe-only";
    else emu_loop(false);
    observing = false;
    execution_finished = std::chrono::steady_clock::now();
    uint64_t guest_elapsed_ns = (observe_only || !pn_phase_known()) ? 0 : guest_now_ns();
    uint64_t host_elapsed_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(execution_finished - execution_started).count();
    if (snapshot_out && !emu_suspend(snapshot_out)) { fprintf(stderr, "Snapshot save failed\n"); return 2; }
    if (save_flash && flash_save_as(save_flash) != 0) { fprintf(stderr, "NAND save failed\n"); return 2; }
    if (lcd_path && !save_lcd_state(lcd_path)) { perror(lcd_path); return 2; }
    if (frame_path) {
        std::vector<uint16_t> frame(320 * 240);
        lcd_cx_draw_frame(frame.data());
        FILE *f = fopen(frame_path, "wb");
        if (!f) { perror(frame_path); return 2; }
        fputs("P6\n320 240\n255\n", f);
        for (uint16_t pixel : frame) {
            uint8_t rgb[3] = {uint8_t(((pixel >> 11) & 31) * 255 / 31), uint8_t(((pixel >> 5) & 63) * 255 / 63), uint8_t((pixel & 31) * 255 / 31)};
            if (fwrite(rgb, 1, 3, f) != 3) { fclose(f); return 2; }
        }
        fclose(f);
    }
    if (trace_file) {
        uint64_t begin = steps > 256 ? steps - 256 : 0;
        if (record_instruction_tail)
            for (uint64_t i = begin; i < steps; ++i) print_instruction(trace_file, "tail-instruction", tail[i % 256]);
        fclose(trace_file);
    }
    for (const auto &d : dumps) {
        void *p = phys_mem_ptr(d.address, d.size);
        if (!p) { fprintf(stderr, "Dump outside physical memory\n"); return 2; }
        FILE *f = fopen(d.path.c_str(), "wb");
        if (!f || fwrite(p, 1, d.size, f) != d.size) { perror(d.path.c_str()); if(f) fclose(f); return 2; }
        fclose(f);
    }
    FILE *out = summary_path ? fopen(summary_path, "w") : stdout;
    if (!out) { perror(summary_path); return 2; }
    fprintf(out, "{\"model\":\"%s\",\"product\":%u,\"ram_mib\":%u,\"sram_bytes\":%u,\"instructions\":%" PRIu64 ",\"mmio_accesses\":%" PRIu64 ",\"unsupported_accesses\":%" PRIu64 ",\"stop_reason\":\"%s\",\"pc\":%u,\"cpsr\":%u,\"control\":%u,\"ttbr\":%u,\"registers\":",
            model, product, ram_mib, mem_areas[2].size, steps, io_count, bad_count, stop_reason, arm.reg[15], get_cpsr(), arm.control, arm.translation_table_base);
    print_registers(out);
    if (pn_cm_identity_profile == PN_CX_IDENTITY || pn_cm_identity_profile == PN_CX2_IDENTITY) fprintf(out, ",\"features\":%u", features);
    pn_print_usbmode_profile(out);
    const lcd_state *observed_lcd = pn_observe_lcd();
    fprintf(out, ",\"lcd_cursor\":{\"control\":%u,\"config\":%u,\"xy\":%u,\"clip\":%u,\"palette\":[%u,%u]}",
            observed_lcd->cursor_control, observed_lcd->cursor_config, observed_lcd->cursor_xy,
            observed_lcd->cursor_clip, observed_lcd->cursor_palette[0], observed_lcd->cursor_palette[1]);
    fprintf(out, ",\"power_state\":{\"clocks\":%u,\"wake_mask\":%u,\"disable\":%u,\"disable2\":%u,\"on_irq_enabled\":%s,\"lcd_control\":%u},\"timed_key_events\":[",
            pmu.clocks, pmu.wake_mask, pmu.disable, pmu.disable2, pmu.on_irq_enabled ? "true" : "false", pn_observe_lcd()->control);
    for (size_t i = 0; i < timed_key_events.size(); ++i) {
        const auto &k = timed_key_events[i];
        fprintf(out, "%s{\"requested_ns\":%" PRIu64 ",\"row\":%d,\"col\":%d,\"pressed\":%s,\"applied\":%s}", i ? "," : "", k.at, k.row, k.col, k.pressed ? "true" : "false", k.applied ? "true" : "false");
    }
    fputs("]", out);
    fputs(",\"timed_touch_events\":[", out);
    for (size_t i = 0; i < timed_touch_events.size(); ++i) {
        const auto &t = timed_touch_events[i];
        fprintf(out, "%s{\"requested_ns\":%" PRIu64 ",\"x\":%.9g,\"y\":%.9g,\"contact\":%s,\"down\":%s,\"applied\":%s}", i ? "," : "", t.at, double(t.x), double(t.y), t.contact ? "true" : "false", t.down ? "true" : "false", t.applied ? "true" : "false");
    }
    fputs("]", out);
    fprintf(out, ",\"usb_descriptors_complete\":%s,\"usb_descriptors\":[", usb_descriptors_done ? "true" : "false");
    for (size_t i = 0; i < usb_descriptors.size(); ++i) {
        const auto &d = usb_descriptors[i];
        fprintf(out, "%s{\"value\":%u,\"language\":%u,\"complete\":%s,\"hex\":\"", i ? "," : "", d.value, d.language, d.complete ? "true" : "false");
        for (uint8_t b : d.data) fprintf(out, "%02x", b);
        fputs("\"}", out);
    }
    fputs("]", out);
    fprintf(out, ",\"halted_exception\":%d,\"last_instruction_pc\":%u", halted_exception, current_pc);
    fprintf(out, ",\"usb_protocol\":\"%s\",\"usb_host_packet_queue\":%zu", pn_usb_use_nnse() ? "nnse" : "navnet", nnse_host_packets.size());
    fprintf(out, ",\"instruction_tail_enabled\":%s", record_instruction_tail ? "true" : "false");
    fputs(",\"usb_packet_direction_order\":[\"host-setup\",\"host-data\",\"device-data\"],\"usb_packet_counts\":[", out);
    for (int i = 0; i < 3; ++i) fprintf(out, "%s%" PRIu64, i ? "," : "", usb_packet_counts[i]);
    fputs("],\"usb_packet_bytes\":[", out);
    for (int i = 0; i < 3; ++i) fprintf(out, "%s%" PRIu64, i ? "," : "", usb_packet_bytes[i]);
    fputs("]", out);
    fputs(",\"pc_watches\":[", out);
    for (size_t i = 0; i < pc_watches.size(); ++i) {
        const auto &w = pc_watches[i];
        fprintf(out, "%s{\"pc\":%u,\"hits\":%" PRIu64 ",\"records\":%" PRIu64 "}",
                i ? "," : "", w.address, w.hits, trace_file ? std::min(w.hits, pc_watch_limit) : 0);
    }
    fprintf(out, "],\"os_transfer_progress\":%d,\"usb_actions_started\":%s,\"usb_actions\":[", send_os_progress, usb_actions_started ? "true" : "false");
    for (size_t i = 0; i < usb_actions.size(); ++i) {
        const auto &action = usb_actions[i];
        fprintf(out, "%s{\"action\":%zu,\"kind\":\"%s\",\"remote\":%s,\"progress\":%d,\"finished\":%s,\"entries\":[", i ? "," : "", i,
                usb_kind_name(action.kind), json_string(action.remote).c_str(), action.progress, action.finished ? "true" : "false");
        for (size_t n = 0; n < action.entries.size(); ++n) {
            const auto &entry = action.entries[n];
            fprintf(out, "%s{\"name\":%s,\"bytes\":%u,\"directory\":%s}", n ? "," : "", json_string(entry.name).c_str(), entry.bytes, entry.directory ? "true" : "false");
        }
        fputs("]}", out);
    }
    fprintf(out, "],\"usb_host\":{\"connected\":%s,\"state\":%d,\"sending\":%s,\"pending_actions\":%u},\"usb_device\":{\"command\":%u,\"status\":%u,\"interrupt_enable\":%u,\"device_address\":%u,\"endpoint_list\":%u,\"port_status\":%u,\"otg_status\":%u},\"guest_elapsed_ns\":%" PRIu64 ",\"host_elapsed_ns\":%" PRIu64 ",\"observed_scheduler_seconds\":%" PRIu64 ",\"scheduler_resets\":%" PRIu64 ",\"machine_resets\":%" PRIu64 ",\"reset_fraction_ns\":%" PRIu64 ",\"clock_phase\":{\"start_ticks\":%u,\"start_cpu_hz\":%u,\"end_ticks\":%u,\"end_cpu_hz\":%u,\"resume_resets_phase\":false,\"continuity_known\":%s},\"scheduler_event_counts\":[",
            usblink_connected ? "true" : "false", usblink_state, usblink_sending ? "true" : "false", usblink_queue_size(),
            usb.usbcmd, usb.usbsts, usb.usbintr, usb.deviceaddr, usb.eplistaddr, usb.portsc, usb.otgsc,
            guest_elapsed_ns, host_elapsed_ns, scheduler_seconds, scheduler_resets, machine_resets,
            reset_fraction_ns, initial_phase_ticks, initial_phase_cpu_hz, sched.next_cputick + cycle_count_delta, sched.clock_rates[CLOCK_CPU], pn_phase_known() ? "true" : "false");
    for (int i = 0; i < SCHED_NUM_ITEMS; ++i) fprintf(out, "%s%" PRIu64, i ? "," : "", scheduler_event_counts[i]);
    fprintf(out, "],\"scheduler_observed_active_highwater\":%u,\"exception_counts\":[", scheduler_active_highwater);
    for (int i = 0; i < 8; ++i) fprintf(out, "%s%" PRIu64, i ? "," : "", exception_counts[i]);
    fputs("],\"exception_vector_order\":[\"reset\",\"undefined\",\"swi\",\"prefetch_abort\",\"data_abort\",\"reserved\",\"irq\",\"fiq\"],\"observation_semantics\":\"CPU exceptions may be handled; scheduler counts are not OS queue depth; elapsed time uses actual scheduler wraps and phase, not instruction estimates\",\"mmio_regions\":[", out);
    bool first_region = true;
    for (uint32_t region = 0; region < 65536; ++region) {
        if (!io_reads_by_region[region] && !io_writes_by_region[region]) continue;
        fprintf(out, "%s{\"base\":%u,\"reads\":%" PRIu64 ",\"writes\":%" PRIu64 "}",
                first_region ? "" : ",", region << 16,
                io_reads_by_region[region], io_writes_by_region[region]);
        first_region = false;
    }
    fprintf(out, "],\"interrupt_state\":{\"active\":%u,\"enable\":%u,\"fiq_select\":%u,\"cpu_pending\":%u,\"cpu_events\":%u,\"handler\":%u,\"default_handler\":%u},\"fault_state\":{\"address\":%u,\"data_status\":%u,\"instruction_status\":%u},\"schedule\":{\"clock_rates\":[",
            intr.active, intr.mask[0], intr.mask[1], arm.interrupts, cpu_events,
            intr.irq_handler_cur, intr.irq_handler_def, arm.fault_address,
            arm.data_fault_status, arm.instruction_fault_status);
    for (int i = 0; i < 6; ++i) fprintf(out, "%s%u", i ? "," : "", sched.clock_rates[i]);
    fprintf(out, "],\"next_index\":%d,\"next_cputick\":%u,\"cycle_delta\":%d,\"items\":[",
            sched.next_index, sched.next_cputick, cycle_count_delta);
    for (int i = 0; i < SCHED_NUM_ITEMS; ++i) {
        const auto &item = sched.items[i];
        fprintf(out, "%s{\"index\":%d,\"clock\":%d,\"second\":%d,\"tick\":%u,\"cputick\":%u,\"callback_present\":%s}",
                i ? "," : "", i, int(item.clock), item.second, item.tick, item.cputick,
                item.proc ? "true" : "false");
    }
    fputs("]},\"cx_timers\":[", out);
    const auto *timers = pn_observe_cx_timers();
    for (int i = 0; i < 6; ++i) {
        const auto &timer = timers->timer[i / 2][i % 2];
        fprintf(out, "%s{\"pair\":%d,\"timer\":%d,\"load\":%u,\"value\":%u,\"control\":%u,\"interrupt\":%u,\"reload\":%u,\"prescale\":%u}",
                i ? "," : "", i / 2, i % 2, timer.load, timer.value, timer.control,
                timer.interrupt, timer.reload, timer.prescale);
    }
    fputs("]}\n", out);
    if (summary_path) fclose(out);
    return pn_phase_faults ? 7 : (pn_pwm_faults ? 6 : (pn_pl022_faults ? 5 : (pn_usb_gate_faults ? 4 : (debugger_seen ? 3 : 0))));
}
