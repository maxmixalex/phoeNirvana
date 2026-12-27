/* SPDX-License-Identifier: MIT
 * Same-CPU storage gateway, offline model only. Reconstructed review draft.
 * The resumed build must independently validate this revision.
 */
#include "gateway.h"
#if defined(PN_SI34_NATIVE_WINDOWS)
#include "native_window.h"
#endif
#if defined(PN_NEST_RUNTIME)
#include "../nest/pn_nest_rel31.h"
#include "../nest/pn_nest_stock31_protocol.h"
#include "../native_app/pn_ndless_resource.h"
const uint32_t pnsg_nest_protocol[4]={0x474e4e50u,3,sizeof(struct pnnest_rel31_request),sizeof(struct pnns_request)};
const uint32_t pnsg_ndless_resource_protocol[PNND_PROTOCOL_WORDS]=PNND_PROTOCOL_VALUES;
#endif

volatile struct pnsg_config pnsg_config = {PNSG_MAGIC, 0, 0, 0, 83, 15555};
volatile struct pnsg_request pnsg_request;
unsigned char pnsg_payload[8192] __attribute__((aligned(16)));
volatile uint32_t pnsg_calls, pnsg_ready, pnsg_busy, pnsg_fault, pnsg_closed;
volatile uint32_t pnsg_last_op, pnsg_last_lba;
static uint32_t sequence;
#if defined(PN_SI3_BOOT_PROGRESS)
/* A typed ARM import from the explicitly paired transient display module. */
extern void pnna_tick(void);
#endif

static uint32_t exclude_interrupts(void)
{
    uint32_t saved, masked;
    __asm__ volatile("mrs %0,cpsr\n\torr %1,%0,#0xc0\n\tmsr cpsr_c,%1"
                     : "=r"(saved), "=&r"(masked) : : "memory", "cc");
    return saved;
}

static void restore_interrupts(uint32_t saved)
{
    __asm__ volatile("msr cpsr_c,%0" : : "r"(saved) : "memory", "cc");
}

static int privileged(void)
{
    uint32_t mode;
    __asm__ volatile("mrs %0,cpsr" : "=r"(mode));
    return (mode & 31u) != 16u;
}

static int configuration_valid(void)
{
    return pnsg_config.magic == PNSG_MAGIC && pnsg_config.table &&
           !(pnsg_config.table & 0x3fffu) && pnsg_config.entry &&
           pnsg_config.stack && !(pnsg_config.stack & 7u) &&
           pnsg_config.epoch && pnsg_config.sectors;
}

static int enter(uint32_t op, uint32_t lba, uint32_t count)
{
    int rc;
#if defined(PN_CM31_GUARD_MARKER)
    /* Includes the boot, Nest and close calls in which an IRQ window
     * may be declined. Check before consuming a sequence number. */
    if (pnsg_guard_power()) return -106;
#endif
    if (sequence == 0xffffffffu) return -104;
    pnsg_request.magic = PNRQ_MAGIC;
    pnsg_request.version = 1;
    pnsg_request.op = op;
    pnsg_request.epoch = pnsg_config.epoch;
    pnsg_request.lba = lba;
    pnsg_request.count = count;
    pnsg_request.payload = (op == 1 || op == 2 || op == 7 || op == 8 || op == 9) ? (uint32_t)pnsg_payload : 0;
    pnsg_request.sequence = ++sequence;
    pnsg_request.status = -100;
    pnsg_request.completed = 0;
    pnsg_last_op = op;
    pnsg_last_lba = lba;
#if defined(PN_SI34_NATIVE_WINDOWS)
    rc = pnsg_enter_windows(&pnsg_request);
#else
    rc = pnsg_enter(&pnsg_request);
#endif
    ++pnsg_calls;
#if defined(PN_NEST_RUNTIME)
    if (rc == PNNEST_BUSY && pnsg_request.status == PNNEST_BUSY) return PNNEST_BUSY;
#endif
    if (rc || pnsg_request.status ||
        ((op == 1 || op == 2) && pnsg_request.completed != count)) return -101;
    return 0;
}

/* Called only with 1..4 whole 2048-byte sectors. Copying byte by byte
 * extends the IRQ/FIQ exclusion over every disk read and write. Use the
 * ARM926 multiple-register transfers on disjoint, aligned RAM. Preserve
 * the existing forward copy for unaligned or overlapping buffers. */
#ifdef PN_SPLIT_GATE
__attribute__((noinline, section(".pn_gate_aux")))
#endif
static void copy_sectors(unsigned char *dst, const unsigned char *src, uint32_t bytes)
{
#if defined(PN_SI34_NATIVE_WINDOWS) && \
        defined(__arm__) && !defined(__thumb__) && defined(__GNUC__)
    uintptr_t d = (uintptr_t)dst, s = (uintptr_t)src;
    if (!((d | s) & 3u) && (d > s ? d - s : s - d) >= bytes) {
        __asm__ volatile(
            "1: ldmia %[src]!, {r3-r6}\n"
            "stmia %[dst]!, {r3-r6}\n"
            "subs %[len], %[len], #16\n"
            "bne 1b"
            : [src] "+&r"(src), [dst] "+&r"(dst), [len] "+&r"(bytes)
            : : "r3", "r4", "r5", "r6", "memory", "cc");
        return;
    }
#endif
    for (uint32_t i = 0; i < bytes; ++i) dst[i] = src[i];
}

#ifdef PN_SI3_BOOT_PROGRESS
#ifdef PN_SPLIT_GATE
__attribute__((noinline, section(".pn_gate_aux")))
#endif
static void transfer_tick(void) {
    /* The private call and bounce copy have completed, the original native
     * TTBR/stack are restored, and the mailbox is no longer busy. Keep the
     * caller's IRQ policy. The existing display owner rechecks phase, native
     * context and panel identity; it does nothing after native UI takeover.
     * Neither a failed request nor the status-only operation may draw. */

    uint32_t control, table;
    /* The display code itself is native-only. Reject a foreign mapping
     * here in the shared gateway, before attempting that instruction
     * fetch; the owner's own checks then decide whether it may draw. */
    __asm__ volatile("mrc p15,0,%0,c1,c0,0\n\tmrc p15,0,%1,c2,c0,0"
             : "=r"(control), "=r"(table) : : "memory");
    if ((control & 1u) && (table & 0xffffc000u) == 0xa4004000u)
        pnna_tick();
}
#endif

int pnsi_resident_transfer(void *unused, uint32_t op, uint32_t lba,
                          void *buffer, uint32_t count)
{
    uint32_t saved;
    int rc = -102;
    (void)unused;
    if (!privileged()) return -102;
#if defined(PN_SI34_NATIVE_WINDOWS)
    uint32_t window_owned=pnsg_window_begin();
#endif
    saved = exclude_interrupts();
    /* Exclusion covers serialization and bounce-buffer copies as well as
     * the address-space switch. This service has no scheduler or IRQ handler. */
    if (!configuration_valid() || pnsg_busy || pnsg_fault || pnsg_closed) goto done;
    rc = -103;
    if (op < 1 || op > 4) goto done;
    if (op <= 2 && (!buffer || !count || count > 4 || lba >= pnsg_config.sectors ||
                   count > pnsg_config.sectors - lba)) goto done;
    if (op >= 3 && (count || lba || buffer)) goto done;
    pnsg_busy = 1;
    rc = 0;
    if (!pnsg_ready) {
        rc = enter(5, 0, 0);
        if (!rc) pnsg_ready = 1;
    }
    if (!rc && op != 4) {
        uint32_t bytes = count * 2048;
        unsigned char *p = (unsigned char *)buffer;
        if (op == 2) copy_sectors(pnsg_payload, p, bytes);
        rc = enter(op, lba, count);
        if (!rc && op == 1) copy_sectors(p, pnsg_payload, bytes);
    }
    if (rc
#if defined(PN_NEST_RUNTIME)
        && rc != PNNEST_BUSY
#endif
       ) pnsg_fault = 1;
#if (defined(PN_CM31_GUARD_MARKER) || defined(PN_SPLIT_GATE)) && defined(PN_SI3_BOOT_PROGRESS) && defined(PN_SI34_NATIVE_WINDOWS)
    if(!rc&&window_owned&&op<=3u){
        extern void pnsg_document_progress(void);
        pnsg_document_progress();
    }
#endif
    pnsg_busy = 0;
done:
    restore_interrupts(saved);
#if defined(PN_SI34_NATIVE_WINDOWS)
    if(window_owned&&pnsg_window_end()) rc=-105;
#endif
#if defined(PN_SI3_BOOT_PROGRESS)
    if (!rc && op <= 3u) transfer_tick();
#endif
    return rc;
}

#ifdef PN_SPLIT_GATE
__attribute__((section(".pn_tail")))
#endif
int pnsg_shutdown(void)
{
    uint32_t saved;
    int rc = -102;
    if (!privileged()) return -102;
#if defined(PN_SI34_NATIVE_WINDOWS)
    uint32_t window_owned=pnsg_window_begin();
#endif
    saved = exclude_interrupts();
    if (!configuration_valid() || pnsg_busy || pnsg_fault) goto done;
    if (pnsg_closed) { rc = 0; goto done; }
    pnsg_busy = 1;
    rc = pnsg_ready ? enter(4, 0, 0) : 0;
    if (!rc) {
        pnsg_ready = 0;
        pnsg_closed = 1;
    } else {
#if defined(PN_NEST_RUNTIME)
        if (rc != PNNEST_BUSY)
#endif
        pnsg_fault = 1;
    }
    pnsg_busy = 0;
done:
    restore_interrupts(saved);
#if defined(PN_SI34_NATIVE_WINDOWS)
    if(window_owned&&pnsg_window_end()) rc=-105;
#endif
    return rc;
}

#ifdef PNND_CX_RESOURCE
/* Only the fixed, pathless read capability can use the per-boot snapshot.
 * Keep the existing guest hash, publication, cancellation and repair paths. */
static __attribute__((noinline, section(".pn_gate_aux")))
int local_resource(struct pnnest_rel31_request *q)
{
    if(q->operation!=PNNEST_REL31_READ||q->cursor||!q->sequence||
       q->expected_size!=PNND_RESOURCE_BYTES||q->offset>PNND_RESOURCE_BYTES||
       !q->bytes||q->bytes>sizeof(q->data))return PNNEST_INVALID;
    for(unsigned i=0;i<sizeof(q->path);i++)if(q->path[i])return PNNEST_INVALID;
    const unsigned char *src=(const void*)PNND_CX_RESOURCE;
    uint32_t n=PNND_RESOURCE_BYTES-q->offset;
    if(n>q->bytes)n=q->bytes;
    for(unsigned i=0;i<n;i++)q->data[i]=src[q->offset+i];
    q->returned=n;
    q->status=0;
    return 0;
}
#endif

#ifdef PN_SPLIT_GATE
__attribute__((section(".pn_tail")))
#endif
int pnsg_nest_exchange(uint32_t op,void *record,uint32_t bytes)
{
#if defined(PN_NEST_RUNTIME)
    uint32_t saved;int rc=PNNEST_INVALID;
    if(!record||!privileged()||
       !(((op==7||op==PNND_READ_OPERATION)&&bytes==sizeof(struct pnnest_rel31_request))||
         (op==8&&bytes==sizeof(struct pnns_request)))||bytes>sizeof(pnsg_payload))return rc;
#if defined(PN_SI34_NATIVE_WINDOWS)
    uint32_t window_owned=pnsg_window_begin();
#endif
    saved=exclude_interrupts();
    if(!configuration_valid()||pnsg_busy||pnsg_fault||pnsg_closed)goto done;
#ifdef PNND_CX_RESOURCE
    if(op==PNND_READ_OPERATION&&*(const uint32_t*)PNND_STAGE_SIZE==PNND_RESOURCE_BYTES){
        rc=local_resource(record);
        goto done;
    }
#endif
    pnsg_busy=1;rc=0;
    if(!pnsg_ready){rc=enter(5,0,0);if(!rc)pnsg_ready=1;}
    if(!rc){
        unsigned char *p=record;
        for(uint32_t i=0;i<bytes;i++)pnsg_payload[i]=p[i];
        rc=enter(op,0,bytes);
        if(!rc)for(uint32_t i=0;i<bytes;i++)p[i]=pnsg_payload[i];
    }
    if(rc&&rc!=PNNEST_BUSY)pnsg_fault=1;
    pnsg_busy=0;
done:restore_interrupts(saved);
#if defined(PN_SI34_NATIVE_WINDOWS)
    if(window_owned&&pnsg_window_end())rc=-105;
#endif
    return rc;
#else
    (void)op;(void)record;(void)bytes;return -6106;
#endif
}
