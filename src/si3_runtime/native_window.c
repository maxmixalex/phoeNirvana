/* SPDX-License-Identifier: MIT
 * Cooperative original interrupt delivery in the guest's own address space.
 * This is an explicitly selected experiment until whole-model qualification.
 */
#include "gateway.h"
#include "native_window.h"
#include "../save_service/pn_guest_lifecycle64.h"

#ifdef PN_SPLIT_GATE
#define WINDOW_CODE __attribute__((section(".pn_irq_text")))
#define HELPER __attribute__((section(".pn_gate_aux")))
#else
#define WINDOW_CODE
#define HELPER
#endif
#define FN(type,a) ((type)(uintptr_t)(a))
extern volatile uint32_t pnsg_busy, pnsg_fault;
volatile struct pnsg_window_state pnsg_window;

static uint32_t word(uint32_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static uint32_t byte(uint32_t a) { return *(volatile uint8_t *)(uintptr_t)a; }
static uint32_t status(void) {
    uint32_t v; __asm__ volatile("mrs %0,cpsr":"=r"(v)); return v;
}
static uint32_t table(void) {
    uint32_t v; __asm__ volatile("mrc p15,0,%0,c2,c0,0":"=r"(v));
    return v&0xffffc000u;
}
static HELPER void masks(uint32_t bits) {
    uint32_t v=(status()&~0xc0u)|(bits&0xc0u);
    __asm__ volatile("msr cpsr_c,%0"::"r"(v):"memory","cc");
}
static HELPER int ordinary(uint32_t task) {
    return table()==0xa4004000u && task>=0x10000000u && task<=PN_GUEST_RAM_END-128u &&
        !(task&3u) && word(PNGL_CURRENT)==task && word(PNGL_EXECUTE)==task &&
        word(task+12u)==0x5441534bu && !byte(task+0x5au) &&
        !word(task+0x38u) && !word(PNGL_PROTECT-0xb8u) &&
        !word(PNGL_PROTECT) && !word(PNGL_PROTECT+4u);
}
static HELPER void uncertain(void) {
    pnsg_window.context_failures++;
    pnsg_fault=1;
}

#ifdef PN_CM31_GUARD_MARKER
/* Native SVC only, with IRQ/FIQ already excluded. The only permitted
 * hardware action is the CM owner's verified PAUSE. Never schedule,
 * re-enable charging, or call through a pointer supplied by the guest. */
static uint32_t guard_seen;
int pnsg_guard_power(void) {
    uint32_t control;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    if (!(control&1u) || table()!=0xa4004000u || (status()&31u)!=19u)
        return 0;
    if ((status()&0xc0u)==0xc0u && word(0x11713018u)==0x31414743u &&
            word(0x11713014u)==PN_CM31_GUARD_MARKER) {
        uint32_t state=word(PN_CM31_GUARD_MARKER);
        if (!state && !guard_seen) return 0; /* before initial capture */
        if (state==0x31574f50u) {
            guard_seen=1;
            int rc=FN(int (*)(void),0x11713010u)();
            if (rc==0 || rc==1) return 0;
        }
    }
    uncertain();
    return -1;
}
#endif

WINDOW_CODE uint32_t pnsg_window_begin(void) {
    uint32_t cpsr=status(), task;
    /* Keep early boot, interrupt callers and callers with their own IRQ
     * exclusion unchanged. A native task must explicitly own this window. */
    if (pnsg_window.enabled || pnsg_busy || pnsg_fault ||
        (cpsr&31u)!=19u || (cpsr&0xc0u) || table()!=0xa4004000u) {
        pnsg_window.declined++; return 0;
    }
    /* NU_Change_Preemption(NO_PREEMPT) also updates Execute. Never
     * reassert it for an owner which was non-preemptible on entry, or
     * allow an IRQ between sampling Current/Execute and the change. */
    masks(0xc0u);
    task=word(PNGL_CURRENT);
    if(!ordinary(task)) { pnsg_window.declined++; masks(cpsr); return 0; }
    uint32_t old=byte(task+0x1bu)?10u:8u;
    int32_t returned=old==10u?FN(int32_t (*)(uint32_t),PNGL_SET_PREEMPTION)(8u):8;
    pnsg_window.owner=task;
    pnsg_window.old_preemption=old;
    pnsg_window.old_if=cpsr&0xc0u;
    pnsg_window.enabled=1;
    pnsg_window.begins++;
    if(returned!=(int32_t)old || !ordinary(task) || byte(task+0x1bu))
        uncertain();
    masks(cpsr);
    return 1;
}

#if defined(PN_SI3_BOOT_PROGRESS) && (defined(PN_CM31_GUARD_MARKER) || defined(PN_SPLIT_GATE))
#define PN_MOUNT_PROGRESS
extern void pnna_tick(void);

/* The Watch task cannot run while the file service owns the CPU. Only
 * poll from a completed cooperative boundary or a successful transfer,
 * never inside a device wait. Preserve the OS reload and reset policy. */
static inline __attribute__((always_inline)) int renew_watch(uint32_t *used, uint32_t left) {
    const uint32_t wd = 0x90060000u;
    if (*used >= 4u || !left || !(word(wd+8u)&1u) ||
        left >= (word(wd)>>1) || word(wd+16u)) return 0;
    ++*used;
    FN(void (*)(void),PNGL_WATCHDOG_POLL)();
    return 1;
}

#ifdef PN_SPLIT_GATE
/* Keep state outside the resident IRQ and payload ABI. CX stage samples
 * are emitted by the guest display hook, which also sees phase changes. */
static uint32_t doc_renewals __attribute__((section(".pn_doc_data")));
static uint32_t doc_mark __attribute__((section(".pn_doc_data")));
#else
static uint32_t doc_ops, doc_renewals, doc_mark, doc_minimum;

static uint32_t record_crc(const uint32_t *words) {
    uint32_t c=~0u;
    for(unsigned i=0;i<14;i++){
        c^=words[i];
        for(unsigned bit=0;bit<32;bit++)c=(c>>1)^(0xedb88320u&(0u-(c&1u)));
    }
    return ~c;
}
static void __attribute__((noinline)) doc_note(unsigned phase,unsigned remaining) {
    volatile uint32_t *slot=(volatile uint32_t *)0x90030f00u;
    uint32_t r[16];
    for(unsigned i=0;i<16;i++)r[i]=slot[i];
    /* Preserve errors, the build identity and forward transitions to Ndless. */
    if(r[0]!=0x54534e50u||r[1]!=0x00400001u||r[6]!=53u||r[7]||
       r[15]!=((~r[14])|1u)||record_crc(r)!=r[14])return;
    if(!++r[3])r[3]=1;
    r[8]=pnsg_config.sectors;
    r[9]=doc_minimum;
    r[10]=0x444f0000u|(phase<<8)|(doc_renewals<<4)|pnsg_request.op;
    r[11]=pnsg_request.lba;
    r[12]=doc_ops;
    r[13]=remaining;
    r[14]=record_crc(r);
    slot[15]=0;
    for(unsigned i=3;i<15;i++)slot[i]=r[i];
    slot[15]=(~r[14])|1u;
}
#endif

HELPER void pnsg_document_progress(void) {
    if (doc_mark == 8u || word(PNGL_BOOT_RECEIPT) != 0x52424e50u) return;
    unsigned phase = word(PNGL_BOOT_RECEIPT+4u);
    if (phase != 5u && phase != 6u && phase != 8u) return;
    uint32_t remaining = word(0x90060004u);
    int renewed = phase == 5u && renew_watch(&doc_renewals, remaining);
#ifdef PN_SPLIT_GATE
    (void)renewed;
#else
    unsigned note = phase != doc_mark || renewed;
    if (phase == 5u) {
        ++doc_ops;
        if (doc_ops == 1 || remaining < doc_minimum) doc_minimum = remaining;
        if (!(doc_ops & 127u)) note = 1;
    }
    if (note) doc_note(phase, remaining);
#endif
    doc_mark = phase;
}

#if defined(PN_SPLIT_GATE) || defined(PN_IRQ_PROBE)
/* Two words read by the boot display and the crash recorder. */
static struct { uint32_t yields, renewals; } init __attribute__((section(".pn_counts")));
#define init_yields init.yields
#define init_renewals init.renewals
__attribute__((used, noinline, section(".pn_mount")))
#else
static uint32_t init_yields, init_renewals;
#endif
static void mount_progress(void) {
    if (table() != 0xa4004000u) return;
    if (pnsg_request.op != 5u) {
#ifdef PN_IRQ_PROBE
        /* Document recovery and Nest can retain the disk for many frames.
         * Sample only in the guest mapping, at existing safe boundaries. */
        if (word(PNGL_BOOT_RECEIPT+4u) > 1u) pnna_tick();
#endif
        return;
    }
    /* The display already limits frames by elapsed time. Only throttle
     * the watchdog checks, so long reads do not skip seven frames. */
    if ((++init_yields & 7u) == 1u && init_renewals < 4u)
        renew_watch(&init_renewals, word(0x90060004u));
    pnna_tick();
}
#endif

WINDOW_CODE void pnsg_window_native(void) {
    /* The assembly boundary has restored native TTBR, domain, control and
     * stack before this instruction. Ordinary task preemption stays off.
     * Hardware IRQ/HISR handling may enqueue real edges; no key is invented
     * or replayed and no event/queue pointer is directly modified. */
    if(!pnsg_window.enabled || !pnsg_busy || pnsg_fault ||
       !ordinary(pnsg_window.owner) || byte(pnsg_window.owner+0x1bu)) {
        uncertain(); return;
    }
#ifdef PN_CM31_GUARD_MARKER
    if (pnsg_guard_power()) return;
#endif
#ifdef PN_MOUNT_PROGRESS
    mount_progress();
#endif
    masks(pnsg_window.old_if);
    __asm__ volatile("nop\n\tnop\n\tnop\n\tnop":::"memory");
    masks(0xc0u);
    pnsg_window.windows++;
    if(!ordinary(pnsg_window.owner) || byte(pnsg_window.owner+0x1bu))
        uncertain();
}

WINDOW_CODE int pnsg_window_end(void) {
    if(!pnsg_window.enabled) return 0;
    uint32_t task=pnsg_window.owner, old=pnsg_window.old_preemption;
    if(!ordinary(task) || byte(task+0x1bu) || pnsg_busy) {
        uncertain(); return -1;
    }
    /* Clear only our receipt before restoring the original scheduler policy.
     * Restoration may immediately let another ordinary client run. */
    pnsg_window.enabled=0;
    pnsg_window.owner=0;
    if(old==10u&&FN(int32_t (*)(uint32_t),PNGL_SET_PREEMPTION)(old)!=8) {
        uncertain(); return -1;
    }
    return pnsg_fault?-1:0;
}

#ifdef PN_CM31_MOUNT_STATS
/* Failed INIT has no sector data. Its first bounce word is a transient
 * display hint only. The full request, return status and completion count
 * remain unchanged. No private pointers cross the page table switch. */
typedef uint32_t hint_word __attribute__((may_alias));
#define MOUNT_HINT (*(volatile hint_word *)(void *)pnsg_payload)
int pnsg_mount_failure(int result) {
    if (pnsg_request.op == 5u && pnsg_request.status) {
        const uint32_t stats = PN_CM31_MOUNT_STATS;
        uint32_t flags = (!!word(stats+4u)) | (!!word(stats+48u) << 1)
                       | (!!word(stats) << 2) | (!!pnsg_window.context_failures << 3);
        /* D5 SS F X YY: physical failure stage, resident fault, flags
         * (mounted, allocation failure, initialized, window failure),
         * low byte of the negated format-3 transaction result. */
        MOUNT_HINT = 0xd5000000u | ((word(PN_CM31_MOUNT_PHYSICAL+4u)&255u)<<16)
                    | ((word(stats+12u)&15u)<<12) | (flags<<8)
                    | ((0u-word(PN_CM31_MOUNT_CORE))&255u);
    }
    return result;
}
uint32_t pnsg_mount_error(uint32_t error) {
    if (error == (uint32_t)-6007 && pnsg_fault && !pnsg_busy &&
        pnsg_request.op == 5u && pnsg_request.status) {
        uint32_t hint = MOUNT_HINT;
        if ((hint>>24) == 0xd5u) return hint;
    }
    return error;
}
#endif
