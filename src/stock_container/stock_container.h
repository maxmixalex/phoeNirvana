#ifndef PHOE_STOCK_CONTAINER_H
#define PHOE_STOCK_CONTAINER_H
#include <stdint.h>
#include <stddef.h>
#include "pnvb_block.h"

/* Offline component only. A separately owned, live REL stack is required.
 * No callbacks, file handles, or physical extents from a retired OS survive
 * by virtue of this interface. The caller serializes and protects all state. */
#define PNSC_HEADER_BYTES 64u
#define PNSC_DATA_OFFSET 2048u
#define PNSC_FORMAT_VERSION 2u
#define PNSC_PATH_BYTES 160u
#define PNSC_BUFFER_BYTES (PNVB_SECTOR_BYTES * PNVB_MAX_TRANSFER_SECTORS)

enum pnsc_result {
    PNSC_OK = 0, PNSC_INVALID = -1, PNSC_IO = -2, PNSC_STATE = -3,
    PNSC_IDENTITY = -4, PNSC_EPOCH = -5
};
enum pnsc_state { PNSC_EMPTY = 0, PNSC_OPEN = 1, PNSC_FAULT = 2, PNSC_CLOSED = 3 };

/* generation identifies a provisioned namespace revision, not a write count.
 * This tuple must come from a trusted external manifest. An unanchored header
 * cannot detect rollback or authenticate contents. Never changes at runtime. */
struct pnsc_identity {
    uint8_t uuid[16];
    uint32_t generation;
    uint32_t sectors;
};
struct pnsc_api {
    int32_t (*open)(uint32_t, const char *, uint32_t, uint32_t);
    int32_t (*read)(int32_t, void *, uint32_t);
    int32_t (*write)(int32_t, const void *, uint32_t);
    int32_t (*seek)(int32_t, int32_t, uint32_t);
    int32_t (*close)(int32_t);
    /* All files must be closed. A successful barrier completes REL/VBF
     * unmount, lower durability, and reconstruction of the service stack. */
    int32_t (*barrier)(void *);
    /* The owner must actually hold the exclusive lease during each call.
     * Checking a number does not itself stop tasks, interrupts, or DMA. */
    int32_t (*lease_valid)(void *, uint32_t);
};
struct pnsc_context {
    const struct pnsc_api *api;
    void *owner;
    struct pnsc_identity identity;
    uintptr_t buffer_lo, buffer_hi;
    uint32_t epoch, state, busy, writes, flushed_writes;
    int32_t fd;
    char path[PNSC_PATH_BYTES];
    uint8_t bounce[PNSC_BUFFER_BYTES];
};
/* Capture epoch in the binding. Reusing the same context for a new lease does
 * not silently revive an old opaque callback handle. Protected owner state. */
struct pnsc_binding { struct pnsc_context *context; uint32_t epoch; };

int32_t pnsc_init(struct pnsc_context *, const struct pnsc_api *, void *owner,
                 const char *path, const struct pnsc_identity *, uint32_t epoch,
                 uintptr_t buffer_lo, uintptr_t buffer_hi);
int32_t pnsc_bind(struct pnsc_binding *, struct pnsc_context *, uint32_t epoch);
int32_t pnsc_transfer(void *, uint32_t op, uint32_t lba, void *, uint32_t count);
int32_t pnsc_shutdown(struct pnsc_context *, uint32_t epoch);
uint32_t pnsc_context_bytes(void);
uint32_t pnsc_binding_bytes(void);

/* Independently reconstructed native stack. These are not old-OS handles.
 * A barrier failure revokes active and the instance must be reconstructed. */
struct pnsc_rel_owner {
    int32_t (*rel_unmount)(uint32_t);
    int32_t (*rel_mount)(uint32_t, uint32_t);
    int32_t (*vbf_unmount)(void *);
    void *(*vbf_mount)(void *);
    int32_t (*lower_sync)(void *);
    void *fml;
    void **vbf_slot;
    void *adapter;
    uint32_t epoch, active, phase;
};
int32_t pnsc_rel_barrier(void *);
int32_t pnsc_rel_lease(void *, uint32_t);
#endif
