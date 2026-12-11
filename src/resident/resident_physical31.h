#ifndef PHOE_RESIDENT_PHYSICAL31_H
#define PHOE_RESIDENT_PHYSICAL31_H
#include <stdint.h>
#ifndef PNR_ARM_ENTRY
#if defined(PN_RESIDENT_COMPACT)
#define PNR_ARM_ENTRY __attribute__((target("arm")))
#else
#define PNR_ARM_ENTRY
#endif
#endif

/* Default: original c4adaaf1... CM OS3.1. A separately generated exact-image
 * platform header can bind the component to original CX addresses; that
 * compilation alone does not qualify its resident lifecycle. All calls run
 * in the caller's ARM context.
 * PNR_PHYSICAL31 requires original physical and logical-lower entries, the
 * verified device MMIO mappings, fresh zero globals, and the bounded runtime
 * heap/locks. No model-sector transport is part of this module.
 */
struct pnr_physical31_stats {
    uint32_t state, failure_stage, fim, fml, vbf;
    uint32_t capacity_bytes, sectors, syncs, format_denials;
};
extern struct pnr_physical31_stats pnr_physical31_stats;

/* Caller first resets its bounded runtime. Setup creates FIM/FML/VBF and the
 * FX registry, but does not call filesystem lock initialization or REL init /
 * mount. The caller then executes 0x1036d870, REL init, and REL mount exactly
 * once. expected_sectors pins the native-derived geometry; no format occurs.
 * Failure is terminal for this loaded capsule; no cleanup/retry is admitted.
 */
PNR_ARM_ENTRY int32_t pnr_physical31_setup(uint32_t expected_sectors);

/* Exclusive caller must have closed the file and successfully unmounted REL.
 * Destroys/recreates original VBF handles and verifies unchanged geometry.
 * This is a candidate model barrier until write/reopen/fault qualification;
 * it makes no hardware power-loss guarantee. No REL flush-only fallback.
 */
PNR_ARM_ENTRY int32_t pnr_physical31_rebuild(void *unused);

/* Candidate bounded completion check after either (1) successful original
 * close+unmount or (2) pnr_physical31_flush_file's policy-qualified public
 * flush under the same exclusive lease. These are independently observed
 * physical-model paths; calling this without either precondition is invalid.
 * One controller-ready sample and the original loop-free NAND status helper;
 * no polling, synthetic tick, VBF rebuild, or host-driven persistence. This
 * remains separately qualified from the conservative rebuild control. */
PNR_ARM_ENTRY int32_t pnr_physical31_complete(void *unused);
extern uint32_t pnr_physical31_last_controller, pnr_physical31_last_nand;
/* Uses the same original descriptor/context resolver and release as public
 * flush to admit the current writable fd and exact native flags0xfa7. It
 * never changes that policy. Then invokes original public flush10396060.
 * Requires the capsule's exclusive lease; failure is terminal. */
PNR_ARM_ENTRY int32_t pnr_physical31_flush_file(int32_t fd);
struct pnr_physical31_flush_stats {
    uint32_t context, flags, file_flags, flushes;
};
extern struct pnr_physical31_flush_stats pnr_physical31_flush_stats;
/* Current model-qualified service barrier. Its caller's existing commit
 * cycle remains available for control and final shutdown. Published symbol2
 * selects qualified public-file-flush+completion for ordinary commits;
 * symbol1 in the preserved older ELF selects close/unmount+completion. */
PNR_ARM_ENTRY int32_t pnr_physical31_sync(void *unused);
extern const uint32_t pnr_physical31_barrier_kind;

/* Terminal release after successful pnr3_close (including REL unmount and
 * lower completion). Exact original VBF/FML/FIM destructors; every heap/lock
 * fault is terminal, including errors ignored by an original destructor.
 * Physical PNR_SHUTDOWN calls this before acknowledging terminal close.
 * RELEASED and FAILED are terminal; neither admits reconstruction in place. */
PNR_ARM_ENTRY int32_t pnr_physical31_release(void);
struct pnr_physical31_release_stats {
    uint32_t started, completed_stage;
    uint32_t original_vbf, original_fml, original_fim;
    int32_t vbf_result, fml_result, fim_result;
    uint32_t heap_before, heap_after, locks_before, locks_after;
};
extern struct pnr_physical31_release_stats pnr_physical31_release_stats;

/* BBM format has boolean success ABI. Return false, not a negative status. */
PNR_ARM_ENTRY uint32_t pnr_physical31_deny_format(void);
#endif
