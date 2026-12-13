#ifndef PHOE_PNSC_TRANSACTION_H
#define PHOE_PNSC_TRANSACTION_H
/* SPDX-License-Identifier: MIT
 * Format 3 ordinary-file redo journal. No NAND/MMIO or host state backend.
 * The owner supplies a live, serialized file service and keeps buffers stable.
 * This component does not turn weak file flush into a durability guarantee.
 */
#include <stdint.h>
#include <stddef.h>

#define PNST_FORMAT_VERSION 3u
#define PNST_SECTOR_BYTES 2048u
#define PNST_MAX_SECTORS_PER_WRITE 4u
#define PNST_MAX_PAYLOAD_BYTES 8192u
#define PNST_SLOT_BYTES (PNST_SECTOR_BYTES + PNST_MAX_PAYLOAD_BYTES)
#define PNST_DATA_OFFSET (PNST_SECTOR_BYTES + 2u * PNST_SLOT_BYTES)
#define PNST_MAX_SECTORS ((0x7fffffffu - PNST_DATA_OFFSET) / PNST_SECTOR_BYTES)

enum pnst_result {
    PNST_OK = 0, PNST_ALREADY_COMMITTED = 1,
    PNST_INVALID = -4001, PNST_IO = -4002, PNST_CORRUPT = -4003,
    PNST_IDENTITY = -4004, PNST_STATE = -4005, PNST_STALE_TXID = -4006,
    PNST_CONFLICT = -4007, PNST_CAPACITY = -4008
};
enum pnst_state { PNST_COLD = 0, PNST_READY = 1, PNST_FAULT = 2, PNST_CLOSED = 3 };

/* Callbacks return zero only for a complete successful operation. On failure
 * a write/resize may have changed a prefix or all of its target; sync may have
 * persisted some/all changes. The caller never retries in a faulted instance.
 *
 * REQUIRED STRONG SYNC CONTRACT: successful sync makes every preceding file
 * byte and length update durable and orders them before subsequent writes.
 * A crash may tear or lose later writes, but may not alter earlier durable
 * bytes. No atomic sector/write assumption is made. CRC32 detects modeled
 * tears; arbitrary media faults, CRC collisions and adversarial modification
 * are not an integrity/authentication guarantee. A weak flush must be rejected
 * by the integration, not passed off as this sync callback.
 *
 * size is ordinary seek-to-end semantics, not a required host fstat. resize
 * is used only by explicit format, on a previously empty file. Normal open,
 * recovery, read and write never create, truncate, replace or rename files.
 */
struct pnst_io {
    int32_t (*read_at)(void *, uint32_t offset, void *, uint32_t bytes);
    int32_t (*write_at)(void *, uint32_t offset, const void *, uint32_t bytes);
    int32_t (*sync)(void *);
    int32_t (*size)(void *, uint32_t *bytes);
    int32_t (*resize)(void *, uint32_t bytes);
};

/* Owned RAM is bounded: one sector of scratch plus scalar metadata. Payloads
 * up to 8192 bytes remain caller-owned. No heap allocation, process oracle,
 * external generation file, persistent handle or saved backend state is used.
 */
struct pnst_context {
    const struct pnst_io *io;
    void *owner;
    uint8_t uuid[16];
    uint32_t sectors, file_bytes, state, busy;
    uint32_t generation, slot, last_lba, last_count, last_crc;
    uint64_t last_txid;
    uint8_t scratch[PNST_SECTOR_BYTES];
    /* Latest journal is durable but its home extent still needs applying.
     * Volatile bookkeeping only; strict open derives recovery from the file. */
    uint32_t pending_home;
};

/* Shared pure header validation. No I/O or modification of input/output on
 * failure. It admits immutable identity/capacity, not a transaction generation.
 * Native adapters can bind the verified file before the first recovery sync. */
struct pnst_identity { uint8_t uuid[16]; uint32_t sectors, file_bytes; };
int32_t pnst_validate_header(const void *header, uint32_t header_bytes,
                             uint32_t file_bytes, const uint8_t expected_uuid[16],
                             uint32_t expected_sectors, struct pnst_identity *);

/* Format preallocates/zero-fills the whole logical disk and slots, persists
 * an initial generation-zero record, then writes the immutable header last.
 * It refuses a nonempty file. UUID must not be all zero. */
int32_t pnst_format(struct pnst_context *, const struct pnst_io *, void *owner,
                    const uint8_t uuid[16], uint32_t sectors);
/* New creation policy: complete legacy format followed by ordinary txid 1
 * writing the already-zero first sector. Both alternating descriptor slots
 * are valid on success. Uses one extra sector of bounded stack, no heap.
 * Existing one-slot media is NOT automatically repaired or upgraded. */
int32_t pnst_format_strict(struct pnst_context *, const struct pnst_io *, void *owner,
                    const uint8_t uuid[16], uint32_t sectors);

/* Open reads identity and generation solely from this file and replays its
 * newest complete committed journal record before returning READY. Optional
 * expected identity/capacity bind the file but are not a generation oracle.
 * Reopen is the only way to leave FAULT. Interrupted valid commits can appear
 * after a previously failed call: callers repeat the same txid and payload.
 * LEGACY CONTROL ONLY: pnst_open may select an older valid descriptor when
 * the latest descriptor is corrupt. Production adapters use open_strict.
 */
int32_t pnst_open(struct pnst_context *, const struct pnst_io *, void *owner,
                  const uint8_t expected_uuid[16], uint32_t expected_sectors);
/* Require TWO valid, adjacent-generation descriptors before any replay/write.
 * A missing, zeroed, torn or corrupt descriptor is PNST_CORRUPT, even when an
 * old slot is valid. This deliberately sacrifices automatic recovery of some
 * unacknowledged torn writes to avoid ambiguous rollback of acknowledged
 * data. It detects corruption, not repairs it; retain the entire file.
 * The original strong-sync requirement and CRC limits still apply. */
int32_t pnst_open_strict(struct pnst_context *, const struct pnst_io *, void *owner,
                  const uint8_t expected_uuid[16], uint32_t expected_sectors);
int32_t pnst_read(struct pnst_context *, uint32_t lba, void *, uint32_t count);

/* txid is nonzero and strictly increasing except an exact repeat of the most
 * recent committed transaction. Exact repeat is checked byte-for-byte, not
 * merely by CRC, and returns ALREADY_COMMITTED. Older txids and conflicting
 * reuse are rejected. Successful acknowledgement follows data durability.
 * Invalid arguments/reused txids make no change; I/O/integrity failures are
 * sticky and no further file operation is admitted until pnst_open succeeds.
 */
int32_t pnst_write(struct pnst_context *, uint64_t txid, uint32_t lba,
                   const void *, uint32_t count);
/* Same format and durable acknowledgement, with latest reads served from its
 * committed journal until home application. The next write orders previous
 * home data and its new payload through one shared strong barrier, followed
 * by the new descriptor barrier. Explicit sync/close completes home data.
 * Only owners using this API for EVERY read may select this policy. */
int32_t pnst_write_journaled(struct pnst_context *, uint64_t txid, uint32_t lba,
                            const void *, uint32_t count);
int32_t pnst_sync(struct pnst_context *);
int32_t pnst_close(struct pnst_context *);
uint32_t pnst_context_bytes(void);
uint32_t pnst_required_bytes(uint32_t sectors);
#endif
