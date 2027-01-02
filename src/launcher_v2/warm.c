/* SPDX-License-Identifier: MIT */
#include "../resident/pn_switch_reader.h"
#include "boot_package.h"
#include "disk_family.h"
#include "disk_ui.h"
#include "pn_compressed.h"
#include "pn_cx_flat.h"
#include "pn_launcher_animation.h"
#include "pn_legacy_lcd_context.h"
#include "pn_sram_layout.h"
#include "pn_switch_io.h"
#include "pn_watchdog_reset.h"
#include "record_resource.h"
#include "warm_power.h"
#include "warm_state.h"
#include <string.h>

#define REG(a) (*(volatile uint32_t*)(uintptr_t)(a))
#define LCD 0xc0000000u
#define MMU_L1 0xa4004000u
/* After the last guest file is closed, a single terminal transition
 * owns the old application's RAM. Keep away from exception vectors,
 * device tables, the private volume service, retained state and CLCD. */
#define PW_SCRATCH 0x10a80000u
#define PW_SLOT 65536u
#define PW_RETIRE 0x5254u
static struct {
    void (*poll)(void);
    int (*touch)(unsigned, unsigned, void*);
    void* (*alloc)(uint32_t);
    void (*free)(void*);
    struct pw_state* seed;
    struct pn_disk_progress ui;
    struct pnla_state screen;
    struct pnla_ops ops;
    struct pn_switch_plan plan;
    unsigned size, ready, extra, used;
    uint32_t service_abi;
} pw;

/* The menu may use its original optional canvas before the transition.
 * The read-only loader uses up to three 64 KiB edit buffers. No allocator
 * or timer function from the old system is used once its RAM is retired. */
void* pn_malloc(uint32_t bytes) {
    if (pw.alloc)
        return pw.alloc(bytes);
    if (!bytes || bytes > PW_SLOT)
        return 0;
    for (unsigned i = 0; i < (PW_LIMIT - PW_SCRATCH) / PW_SLOT; i++) {
        if (pw.used & (1u << i))
            continue;
        pw.used |= 1u << i;
        return (void*)(PW_SCRATCH + i * PW_SLOT);
    }
    return 0;
}
void pn_free(void* p) {
    if (!p)
        return;
    if (pw.free) {
        pw.free(p);
        return;
    }
    uint32_t a = (uint32_t)p;
    if (a >= PW_SCRATCH && a < PW_LIMIT && !(a & (PW_SLOT - 1)))
        pw.used &= ~(1u << ((a - PW_SCRATCH) / PW_SLOT));
}
static void watch(void) {
    if (pw.poll) {
        pw.poll();
        return;
    }
    /* SP805: service at completed I/O boundaries only. Preserve the
     * reload, enable bits and original register-lock state. */
    const uint32_t w = 0x90060000u;
    if ((REG(w + 8) & 1u) && REG(w + 4) < (REG(w) >> 1) && !REG(w + 16)) {
        unsigned locked = REG(w + 0xc00) & 1u;
        if (locked)
            REG(w + 0xc00) = 0x1acce551u;
        REG(w + 12) = 1;
        if (locked)
            REG(w + 0xc00) = 0;
    }
}
static void drain(void) {
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0) : "memory");
}
static uint32_t mask(void* obj) {
    (void)obj;
    return pnba_lock();
}
static void unmask(void* obj, uint32_t v) {
    (void)obj;
    pnba_unlock(v);
}
/* After document settlement the guest may rearm its wait cursor on a timer.
 * Disable the plane and blank its sprite with PL111 transparent pixels. The
 * next OS initializes its own cursor. No full LCD redraw or polling delay. */
static void hide_cursor(void) {
    uint32_t saved = pnba_lock();
    REG(LCD + 0xc00) = 0;
    for (unsigned offset = 0x800; offset < 0xc00; offset += 4)
        REG(LCD + offset) = 0xaaaaaaaau;
    drain();
    pnba_unlock(saved);
}
static uint32_t ticks(void* obj) {
    (void)obj;
    watch();
    /* The native busy cursor can be re-enabled independently of VCOMP,
     * even after a successful unmount. Keep the launcher cursor-free
     * without stopping guest input, timers or power handling. */
    uint32_t cursor = REG(LCD + 0xc00);
    if (cursor & 1u)
        hide_cursor();
    return REG(0x900d0024u);
}
static void prepare_screen(void* obj) {
    (void)obj;
}
static void publish(void* obj, volatile uint16_t* pixels, uint32_t stride, uint32_t first,
                    uint32_t count) {
    (void)obj;
    (void)pixels;
    (void)stride;
    (void)first;
    (void)count;
    __asm__ volatile("1: mrc p15,0,pc,c7,c10,3\nbne 1b" ::: "memory", "cc");
    drain();
}
static int menu(struct pn_disk_progress* ui, const char* title, const char* detail,
                const char* const* items, unsigned count) {
    return pn_disk_menu(&pw.screen, title, detail, items, count, ui);
}
static int setup_screen(void) {
    unsigned ctl = REG(LCD + 24), fb = REG(LCD + 16);
    unsigned stride = pn_lcd_stride(REG(LCD), REG(LCD + 4), REG(LCD + 8));
    if (!stride || (ctl & 0xebf) != 0x82d || fb < CX_RAM ||
        fb > (pw.ui.cx ? CX_TOP : 0x12000000u) - CX_PIXELS || (fb & 7))
        return 0;
    hide_cursor();
    pw.ops.lock = mask;
    pw.ops.unlock = unmask;
    pw.ops.ticks = ticks;
    pw.ops.prepare = prepare_screen;
    pw.ops.publish = publish;
    pw.screen.ops = &pw.ops;
    struct pnba_state* s = &pw.screen.render;
    s->pixels = (void*)fb;
    s->stride = stride;
    s->format = ctl & 256 ? PNBA_RGB565 : PNBA_BGR565;
    s->active = 1;
    pw.ui.menu = menu;
    pw.ui.ops = &pw.ops;
    pw.ui.owner = &pw.screen;
    return 1;
}
void pn_image_progress(struct pn_disk_progress* ui, unsigned done, unsigned total) {
    (void)ui;
    pn_disk_bar(&pw.screen, 3, done, total, PN_SWITCH_LOAD);
}
int pnsg_switch_read(struct pn_switch_request* q) {
    unsigned cx = pw.ui.cx;
    uint32_t base = cx ? 0x11538f30u : 0x11539998u;
    uint32_t flag = cx ? 0x1153b080u : 0x11539a38u;
    int (*enter)(void*) = (void*)(cx ? 0x1153b0bcu : 0x115397a0u);
    void* mailbox = (void*)(cx ? 0x11539000u : 0x11539a50u);
    int rc = -1;
    uint32_t saved = pnba_lock(), target = REG(base + 12);
    if (REG(base) != 0x33475350u || REG(base + 4) != (cx ? 0x116b0000u : 0x1153c000u) ||
        target != (cx ? 0x131034ecu : 0x11e03528u) || REG(base + 16) != PNNEST_RETAINED_EPOCH ||
        REG(flag) || REG(cx ? flag - 4 : flag + 4) || REG(cx ? flag - 8 : flag + 8) ||
        REG(cx ? flag + 4 : flag + 12) != 1 || q->bytes > sizeof(q->data))
        goto end;
    REG(flag) = 1;
    memcpy(mailbox, q, PNSW_HEADER);
    REG(base + 12) = cx ? 0x1310e000u : 0x11e0e000u;
    drain();
    rc = enter(mailbox);
    REG(base + 12) = target;
    if (!rc)
        memcpy(q, mailbox, PNSW_HEADER + q->bytes);
    REG(flag) = 0;
    drain();
end:
    pnba_unlock(saved);
    watch();
    return rc;
}

/* The guest already owns the controller and provides the same page-4
 * report without requiring guest Ndless. Its native service returns 0 on
 * success, while the stock launcher's Ndless binding returns nonzero. */
int pn_touchpad_read(unsigned offset, unsigned last, void* packet) {
    return pw.touch && !pw.touch(offset, last, packet);
}
/* Retain the actual private service ABI, not the stock OS version.
 * Both this and Documents were captured before the first detach. */
static const struct pnnest_handoff* mounted_root(const struct pw_state* seed) {
    if (pw.ui.cx)
        return &((const struct cx_bindings*)(const void*)seed->bindings)->nest.handoff;
    return (const void*)((const uint8_t*)seed->context + PNNEST_HANDOFF_OFFSET);
}
uint32_t pw_signature(void) {
    return pw.service_abi;
}

static unsigned identity(uint32_t a, uint32_t length) {
    uint32_t first;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(first));
    first &= ~0x3fffu;
    if (first != MMU_L1 || !length || length > 0x1000000 || a < CX_RAM ||
        a > (pw.ui.cx ? CX_TOP : 0x12000000u) - length)
        return 0;
    unsigned end = a + length;
    for (uint32_t p = a & ~4095u; p < end; p += 4096) {
        unsigned d = REG(first + (p >> 20) * 4);
        if ((d & 3) == 2 && (d >> 20) == (p >> 20))
            continue;
        if ((d & 3) != 1)
            return 0;
        uint32_t coarse = d & ~1023u;
        if (!((coarse >= 0xa4000000u && coarse < 0xa4020000u) ||
              (coarse >= CX_RAM && coarse < (pw.ui.cx ? CX_TOP : 0x12000000u))))
            return 0;
        uint32_t l2 = REG(coarse + ((p >> 12) & 255u) * 4);
        if ((l2 & 3) == 2 && (l2 >> 12) == (p >> 12))
            continue;
        if ((l2 & 3) == 1 && (l2 >> 16) == (p >> 16))
            continue;
        return 0;
    }
    return 1;
}
static uint8_t* segment(void* owner, unsigned offset, unsigned* length) {
    (void)owner;
    if (offset >= pw.size)
        return 0;
    if (*length > pw.size - offset)
        *length = pw.size - offset;
    return (uint8_t*)(PW_INPUT + offset);
}
static int load_resource(void) {
    if (!pw.ui.cx)
        return 1;
    extern volatile int* pn_errno_addr(void);
    *pn_errno_addr() = 0;
    void* file = open_resource(pw.plan.disk);
    if (!file)
        return *pn_errno_addr() == 2;
    uint8_t extra;
    if (pn_fread((void*)(PW_INPUT + pw.size), 1, PNND_RESOURCE_BYTES, file) ==
            PNND_RESOURCE_BYTES &&
        !pn_fread(&extra, 1, 1, file) && !pn_ferror(file))
        pw.extra = PNND_RESOURCE_BYTES;
    return !pn_fclose(file);
}
static int bind_disk(struct pw_state* seed, struct pn_switch_plan* plan) {
    struct pnnest_handoff handoff;
    char path[128] = {'A', ':'};
    for (unsigned i = 0; i < 126; i++) {
        char c = plan->disk[i];
        if (!c)
            break;
        path[i + 2] = c == '/' ? '\\' : c;
    }
    if (path[127] || plan->slot >= PN_DISK_COUNT ||
        pnnest_handoff_native_paths(&handoff, path, mounted_root(seed)->host_documents))
        return 0;
    if (!pw.ui.cx) {
        uint8_t* context = (void*)seed->context;
        context[PN_DISK_SLOT] = (uint8_t)(plan->slot + 1);
        context[PN_DISK_SLOT + 1] = (uint8_t)~context[PN_DISK_SLOT];
        memcpy(context + PNNEST_HANDOFF_OFFSET, &handoff, sizeof(handoff));
        return 1;
    }
    struct cx_bindings* b = (void*)seed->bindings;
    const uint8_t* id = pn_cx_disk_id[plan->slot];
    memcpy(b->identity, id, 16);
    memcpy(b->identity + 16, id + 24, 4);
    memcpy(b->identity + 20, id + 16, 4);
    memcpy(&b->sectors, id + 16, 4);
    memcpy(b->path, path, sizeof(path));
    memset(&b->nest, 0, sizeof(b->nest));
    memset(b->authority, 0, sizeof(b->authority));
    return !pnnest_retained_install(&b->nest, sizeof(b->nest), &handoff, PNNEST_BOOT_CONTEXT_BYTES,
                                    pw_signature(), PNNEST_RETAINED_EPOCH) &&
           !pnnest_handoff_install_authority(&handoff, PNNEST_BOOT_CONTEXT_BYTES, pw_signature(),
                                             b->authority, sizeof(b->authority),
                                             PNNEST_RETAINED_EPOCH);
}
unsigned pw_prepare(uint32_t alloc, uint32_t release, uint32_t poll, uint32_t touch,
                    uint8_t* base) {
    memset(base + PW_BYTES, 0, 0x6000);
    struct pw_state* seed = (void*)(base + PW_DATA);
    if (seed->magic != PW_SEED || !seed->running || !seed->decoder || seed->decoder > PW_DECODER ||
        (seed->model != 1 && seed->model != 2) || alloc < 0x10000000 || alloc >= 0x114f0000 ||
        release < 0x10000000 || release >= 0x114f0000)
        return 0;
    if (poll < 0x10000000u || poll >= 0x11800000u || touch < CX_RAM || touch >= 0x114f0000u)
        return 0;
    pw.touch = (void*)touch;
    pw.poll = (void*)poll;
    pw.alloc = (void*)alloc;
    pw.free = (void*)release;
    pw.seed = seed;
    pw.ui.cx = seed->model == 1;
    pw.ui.product = seed->choices.product;
    const struct pnnest_handoff* root = mounted_root(seed);
    pw.service_abi = root->stock_signature;
    if (!root->reserved || !pnnest_handoff_valid(root, PNNEST_BOOT_CONTEXT_BYTES, pw.service_abi))
        return 0;
    if (!identity((uint32_t)base, PW_END) || !pw_power_ready(pw.ui.cx) || !setup_screen())
        return 0;
    /* Once the picker runs, the stock watchdog task may have become
     * runnable while the shutdown owner was polling keys. Even Esc/On
     * must leave via the retained stack. With no target, close_host()
     * still runs exactly once and the launcher cold-restarts the host. */
    pw.ready = 0;
    if (!pn_switch_pick(&pw.ui, &seed->choices, seed->running))
        return PW_RETIRE;
    unsigned bytes = pn_boot_length(&pw.ui), slot;
    const char* reason;
    if (!pn_switch_idle())
        reason = "Host storage read failed.";
    else if (bytes < 146)
        reason = "Cannot read OS or runtime.";
    else if (bytes >=
             (pw.ui.cx ? PW_SCRATCH - PW_INPUT - PNND_RESOURCE_BYTES : 0x700000u) - PW_BYTES)
        reason = "Image exceeds loader memory.";
    else if (!pn_switch_inspect(&pw.ui, &slot) || !pn_switch_idle())
        reason = "Cannot open target disk.";
    else if (!identity(PW_INPUT, PW_LIMIT - PW_INPUT) ||
             cx_intersects(REG(LCD + 16), CX_PIXELS, PW_INPUT, PW_LIMIT - PW_INPUT))
        reason = "Loader memory unavailable.";
    else {
        pw.size = bytes;
        pw.ready = PW_SEED;
        return PW_RETIRE;
    }
    const char* action[] = {"Restart Host OS"};
    pw.ui.mode = PN_MENU_LIST;
    menu(&pw.ui, "Switch stopped", reason, action, 1);
    return PW_RETIRE;
}
extern void pw_physical(uint8_t*) __attribute__((noreturn));
/* Called only from the verified terminal path after document settlement
 * and full inner unmount. From here on even an I/O error must go through
 * the normal host volume shutdown and then cold restart. */
__attribute__((noreturn)) void pw_retired(int (*close_host)(void), uint8_t* base) {
    uint32_t mode;
    __asm__ volatile("mrs %0,cpsr" : "=r"(mode));
    int ready = (mode & 0xc0u) == 0xc0u && pw.ready == PW_SEED && pw.size &&
                pw.seed == (void*)(base + PW_DATA) && identity((uint32_t)base, PW_END) &&
                identity(PW_INPUT, PW_LIMIT - PW_INPUT) &&
                !cx_intersects(REG(LCD + 16), CX_PIXELS, PW_INPUT, PW_LIMIT - PW_INPUT);
    hide_cursor();
    pw.ready = 0;
    pw.alloc = 0;
    pw.free = 0;
    pw.poll = 0;
    pw.touch = 0;
    if (ready) {
        pn_watchdog_enable_clock();
        watch();
        ready = pw_usb_drain() && pn_switch_stage(&pw.ui, 0, segment, pw.size, &pw.plan) &&
                load_resource() && bind_disk(pw.seed, &pw.plan) && pn_switch_idle() && !pw.used;
    }
    if (!close_host() || !ready)
        pn_watchdog_reset_original();
    pw.seed->running = pw.plan.instance;
    struct pn_legacy_lcd_boot* lcd = (void*)((uint8_t*)pw.seed->context + PN_LCD_BOOT_OFFSET);
    unsigned frame = REG(LCD + 16), ctl = REG(LCD + 24);
    if ((ctl & 0xebfu) != 0x82du || frame < CX_RAM || (frame & 7u) ||
        frame > (pw.ui.cx ? CX_TOP : 0x12000000u) - CX_PIXELS ||
        cx_intersects(frame, CX_PIXELS, PW_INPUT, pw.size + pw.extra + PW_BYTES) ||
        !pn_lcd_stride(REG(LCD), REG(LCD + 4), REG(LCD + 8)))
        pn_watchdog_reset_original();
    for (unsigned i = 0; i < 4; i++)
        lcd->timing[i] = REG(LCD + 4 * i);
    lcd->control = ctl;
    if (!pw.ui.cx)
        lcd->crc32 = pncp_crc32(lcd, 124);
    if (!pw_power_commit(pw.ui.cx, pw.seed->context, (void*)pw.seed->bindings))
        pn_watchdog_reset_original();
    pw_physical(base);
}
void pw_gather(uint8_t* base) {
    if (!pw_devices_stop())
        pn_watchdog_reset_original();
    struct pw_state* seed = (void*)(base + PW_DATA);
    memcpy((void*)(PW_INPUT + pw.size + pw.extra), base, PW_BYTES);
    uint32_t source = PW_INPUT;
    if (pw.ui.cx) {
        struct cx_transfer* t = (void*)(base + 0x1e000);
        memcpy(&t->bindings, seed->bindings, sizeof(t->bindings));
        t->count = 1;
        t->os_id = pw.plan.os;
        t->trailing = t->resource = pw.extra;
        t->part[0].data = (void*)PW_INPUT;
        t->part[0].size = pw.size + pw.extra + PW_BYTES;
        source = (uint32_t)t;
    }
    memcpy((void*)PN_SRAM_STAGE, base + PW_CODE, seed->decoder);
    memcpy((void*)PN_BOOT_CONTEXT_SRAM, seed->context, sizeof(seed->context));
    drain();
    ((void (*)(uint32_t, uint32_t, uint32_t))PN_SRAM_STAGE)(source, pw.size, seed->model);
    pn_watchdog_reset_original();
}
