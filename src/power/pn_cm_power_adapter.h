/* SPDX-License-Identifier: MIT
 * CM adapter lifetime: verified SRAM handoff -> native save -> CM leaf ->
 * original Boot1/native restore. No native context or IRQ callback is replaced.
 */
#ifndef PN_CM_POWER_ADAPTER_H
#define PN_CM_POWER_ADAPTER_H
#include "pn_cm_power_borrow.h"
#include "pn_platform_identity.h"
#define PN_CM_ADAPTER_BASE 0x116fc000u
#define PN_CM_ADAPTER_LIMIT 0x116fe000u
#define PN_CM_ADAPTER_WAKE_ON (1u<<13) /* Functional CM profile inference. */
struct pn_cm_power_bus {
    void *context;
    int (*read32)(void *,uint32_t,uint32_t *);
    int (*write32)(void *,uint32_t,uint32_t);
};
struct pn_cm_power_state {
    uint32_t magic,phase,generation,completed;
    struct pn_platform_identity identity;
    uint32_t identity_crc;
    uint32_t wake_mask,gate18,gate20,gpio154,clock;
    uint32_t saved_crc;
    int32_t last_error;
    struct pn_cm_power_borrowed borrowed;
    uint32_t vic_enable,vic_routing_crc;
};
enum { PN_CM_ADAPTER_READY=1, PN_CM_ADAPTER_ARMED=2, PN_CM_ADAPTER_RESTORING=3,
       PN_CM_ADAPTER_QUERY_CHECKED=4, PN_CM_ADAPTER_QUERY_PENDING=5,
       PN_CM_ADAPTER_CANCEL_PENDING=6, PN_CM_ADAPTER_CANCEL_UNWOUND=7 };
enum { PN_CM_ADAPTER_IDENTITY=-10,PN_CM_ADAPTER_STATE=-11,
       PN_CM_ADAPTER_BUS=-12,PN_CM_ADAPTER_VERIFY=-13,PN_CM_ADAPTER_NATIVE_REJECT=-14 };
/* Caller executes once, with I/F masked, MMU/Dcache off, after verified decode
 * and runtime binding, before pnda_handoff. src is the complete SRAM PNPI;
 * tags are the current Launcher compilation's own constants. Never retain src.
 * A second call refuses without changing the existing lifetime. */
int pn_cm_adapter_capture(struct pn_cm_power_state *,
    const struct pn_platform_identity *,uint32_t tag0,uint32_t tag1);
int pn_cm_adapter_prepare(struct pn_cm_power_state *,
    const struct pn_cm_power_memory *,const struct pn_cm_power_bus *,
    const struct pn_cm_power_preconditions *);
/* Called only after native five-range SRAM restoration and TTBR restoration.
 * It restores the observed pre-leaf words, never stock gate constants. */
int pn_cm_adapter_restore(struct pn_cm_power_state *,const struct pn_cm_power_bus *);
/* Native CPU context and original task SP must already be restored. Caller
 * masks I/F for this transaction and keeps them masked on failure. No pending
 * source is acknowledged; only the previously captured enable is restored. */
int pn_cm_adapter_resume_irqs(struct pn_cm_power_state *,const struct pn_cm_power_bus *);
/* Exact two native Off callers only. The first query precedes IRQ resume;
 * the policy query consumes that completed lifetime. Unknown/stale records
 * return an error, never an enum that the native policy could treat as wake. */
int pn_cm_adapter_wake_query(struct pn_cm_power_state *,uint32_t reason,uint32_t phase);
/* Marks a verified final Off rollback, or the distinct NATIVE_REJECT error
 * after the native wrapper has proved the original pre-finalizer -1 return,
 * callsite, task frame and complete stack bounds. No sleeping generation or
 * completion is created. The result is never a hardware wake enum. */
int pn_cm_adapter_cancel(struct pn_cm_power_state *,int rejected);
/* Runtime AAPCS entry points exported in the module manifest. */
int pn_cm_power_capture(const struct pn_platform_identity *,uint32_t,uint32_t);
int pn_cm_power_enter(uint32_t native_command);
void pn_cm_power_restore(void);
void pn_cm_power_resume_devices(void);
void pn_cm_power_wake_context(void);
void pn_cm_power_wake_policy(void);
/* Naked stack boundary called at native 10104bb8, after native context save
 * and the first native timer. Only the delayed native header and our final
 * power entry execute on owned RAM. Failure restores the native timer stack. */
void pn_cm_power_finalize(void);
extern struct pn_cm_power_state pn_cm_power_state;
#endif
