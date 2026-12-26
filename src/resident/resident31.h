#ifndef PHOE_RESIDENT31_H
#define PHOE_RESIDENT31_H
#include <stdint.h>
#include "stock_container.h"
#if defined(PN_RESIDENT_COMPACT)
#define PNR_ARM_ENTRY __attribute__((target("arm")))
#else
#define PNR_ARM_ENTRY
#endif
#if defined(PN_RESIDENT_FORMAT3)
#include "resident_format3.h"
#endif

/* Profile-specific ARM926 service ABI. The gateway supplies serialization,
 * address-space switching and interrupt exclusion. No physical NAND driver
 * is supplied by this logical-media research implementation. */
#define PNR_MAGIC 0x33524e50u
#define PNR_VERSION 1u
#if defined(PN_RESIDENT_NEST) && defined(PNR_PHYSICAL31)
/* One page of this resident-only arena backs the completed-cleanup code.
 * The fixed388-page capsule and1852KiB total reservation do not grow. */
#define PNR_HEAP_BYTES (764u * 1024u)
#else
#define PNR_HEAP_BYTES (768u * 1024u)
#endif
#define PNR_LOCKS 128u
#define PNR_SEMAPHORE_MAX 128u
/* Virtual addresses in the resident map. The CX 4.5 image occupies
 * the old CM private arena. Keep both the geometry and guard relative.
 * Set PNR_PRIVATE_ADDRESS on the linker command line to the same base. */
#ifndef PNR_SHARED_LO
#define PNR_SHARED_LO 0x11538000u
#endif
#ifndef PNR_PRIVATE_LO
#define PNR_PRIVATE_LO 0x11000000u
#endif
#define PNR_SHARED_HI (PNR_SHARED_LO + 0x4000u)
#define PNR_PRIVATE_HI (PNR_PRIVATE_LO + 0x100000u)
#define PNR_PRIVATE_LIMIT (PNR_PRIVATE_LO + 0xfb000u)
#define PNR_STACK_LO (PNR_PRIVATE_LO + 0xfc000u)
#define PNR_STACK_TOP PNR_PRIVATE_HI

enum pnr_operation { PNR_READ=1, PNR_WRITE=2, PNR_SYNC=3,
                     PNR_SHUTDOWN=4, PNR_INIT=5, PNR_STATUS=6,
                     PNR_NEST_READ=7, PNR_NEST_DESTINATION=8,
                     PNR_NDLESS_READ=9 };
enum pnr_fault { PNR_HEALTHY=0, PNR_HEAP_CORRUPT=1, PNR_LOCK_FAULT=2,
                 PNR_LOWER_FAULT=3, PNR_DENIED_ENTRY=4, PNR_FILE_FAULT=5 };
struct pnr_request {
    uint32_t magic, version, op, epoch, lba, count, payload, sequence;
    int32_t status;
    uint32_t completed;
};
struct pnr_config {
    uint32_t magic, version, shared_lo, shared_hi, outer_sectors, epoch;
    struct pnsc_identity identity;
    uint32_t request_ptr, payload_ptr;
};
_Static_assert(sizeof(struct pnr_config)==56, "resident config ABI");
_Static_assert(sizeof(struct pnr_request)==40, "resident request ABI");
struct pnr_stats {
    uint32_t initialized, mounted, busy, fault, last_sequence;
    uint32_t calls, reads, writes, syncs, lower_calls, lower_completed_sectors;
    uint32_t allocation_calls, allocation_failures, heap_live, heap_peak;
    uint32_t heap_blocks, heap_blocks_peak, locks_live, locks_peak, diagnostics;
};
extern const struct pnr_config pnr_configuration;
#if defined(PN_RESIDENT_NEST)
#define PNR_NEST_AUTHORITY_MAGIC 0x414e4e50u
#define PNR_NEST_AUTHORITY_VERSION 2u
/* Written only by trusted setup before entering the guest, in resident private
 * memory. No gateway bind/root-setting operation exists. Zero is disabled. */
struct pnr_nest_authority {
    uint32_t magic,version,epoch,bytes;
    char source_queue_native[256],destination_docs_native[256];
};
_Static_assert(sizeof(struct pnr_nest_authority)==528,"Nest private roots ABI");
extern struct pnr_nest_authority pnr_nest_authority;
extern const uint32_t pnr_nest_layout[5];
#endif
extern struct pnr_stats pnr_stats;
#if defined(PN_RESIDENT_FORMAT3)
extern struct pnr3_service pnr_format3;
#else
extern struct pnsc_context pnr_container;
#endif
extern uint8_t pnr_lower_buffer[PNSC_BUFFER_BYTES];

PNR_ARM_ENTRY int32_t pnr_service_entry(struct pnr_request *);
PNR_ARM_ENTRY int32_t pnr_initialize(void);
/* Initialization/testing entry. A loaded capsule has one lifecycle only;
 * reset is rejected after initialization or while allocations/locks are live. */
PNR_ARM_ENTRY int32_t pnr_runtime_reset(void);
/* Read-only full bounded heap and lock-accounting consistency check.
 * A cache semaphore token can remain owned until its native VBF destructor.
 * This does not prove quiescence or reset a loaded capsule. */
PNR_ARM_ENTRY int pnr_runtime_consistent(void);
PNR_ARM_ENTRY void *pnr_allocate(uint32_t);
PNR_ARM_ENTRY void pnr_free(void *);
PNR_ARM_ENTRY int32_t pnr_os_allocate(uint32_t, void **, uint32_t);
PNR_ARM_ENTRY int32_t pnr_lock_create(void *, const char *, uint32_t);
PNR_ARM_ENTRY int32_t pnr_lock_destroy(void *);
PNR_ARM_ENTRY int32_t pnr_lock_acquire(void *);
PNR_ARM_ENTRY int32_t pnr_lock_release(void *);
PNR_ARM_ENTRY int32_t pnr_diagnostic(const char *);
PNR_ARM_ENTRY int32_t pnr_deny(void);
PNR_ARM_ENTRY uint32_t pnr_lower_read(uint32_t, uint32_t, uint32_t, void *);
PNR_ARM_ENTRY uint32_t pnr_lower_write(uint32_t, uint32_t, uint32_t, const void *);
PNR_ARM_ENTRY int32_t pnr_lower_discard(uint32_t, uint32_t, uint32_t);
PNR_ARM_ENTRY int32_t pnr_lower_sync(void *);
/* Explicit model transport boundary, never an ARM file/heap/lock emulator.
 * r0 operation(1read/2write/3sync), r1 LBA, r2 count<=4, r3 exact bounce.
 * Return 0 only after the whole bounded operation completes. */
PNR_ARM_ENTRY int32_t pnr_model_transport(uint32_t, uint32_t, uint32_t, void *);
#endif
