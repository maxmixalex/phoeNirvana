/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_H
#define PHOE_NEST_H
#include <stdint.h>

#define PNNEST_PATH_BYTES 256u
#define PNNEST_BUFFER_BYTES 1024u
#define PNNEST_RECORD_BYTES 544u
#define PNNEST_RECORDS 4u
#define PNNEST_MAX_FILE_BYTES 0x7fffffffu

enum pnnest_result {
    PNNEST_OK=0, PNNEST_ABSENT=1, PNNEST_PENDING_DURABILITY=2,
    PNNEST_CANCELLED=3, PNNEST_LOW_BATTERY=4,
    PNNEST_INVALID=-6101, PNNEST_IO=-6102, PNNEST_BUSY=-6103,
    PNNEST_CONFLICT=-6104, PNNEST_CORRUPT=-6105, PNNEST_UNSUPPORTED=-6106,
    PNNEST_NO_SPACE=-6107, PNNEST_NO_MEMORY=-6108, PNNEST_LIMIT=-6109
};
enum pnnest_direction { PNNEST_INBOUND=1, PNNEST_OUTBOUND=2 };
enum pnnest_object { PNNEST_SOURCE=1, PNNEST_TEMP=2, PNNEST_TARGET=3 };
enum pnnest_phase { PNNEST_COPYING=1, PNNEST_READY=2,
                    PNNEST_PUBLISHED=3, PNNEST_SOURCE_REMOVED=4 };
enum pnnest_kind { PNNEST_REGULAR=1, PNNEST_DIRECTORY=2, PNNEST_OTHER=3 };

/* Opaque, non-reusable, persistent identities. A name, hash, timestamp,
 * inode alone, RAM pointer or caller Boolean is NOT such an identity.
 * revision changes on every content/length mutation, even restoration of
 * identical bytes. owner is zero for ordinary files or the creating txid.
 */
struct pnnest_token { uint8_t bytes[16]; };
struct pnnest_identity {
    struct pnnest_token object, revision, owner;
};
struct pnnest_metadata {
    struct pnnest_identity id;
    uint32_t bytes, kind;
};
struct pnnest_roots {
    struct pnnest_token source_volume, source_root, target_volume, target_root;
};

/* The actual backend resolves these semantics while acquiring an exclusive,
 * no-wait lease on BOTH filesystems and stable roots:
 * INBOUND: launcher executable's parent/nest -> guest user-documents root.
 * OUTBOUND: guest user-documents/phoeNirvana/nest -> host user-documents root.
 * Never infer these from an A: drive label or the current working directory.
 * Reject roots which alias each other, symlinks, mount traversal, protected
 * files, launcher/container files, and directory aliases outside these roots.
 * The engine validates bounded UTF-8 relative paths; backend additionally
 * checks its real Unicode normalization/case equivalence. Existing equivalent
 * names, including directories, are conflicts. No directory merge. Nested
 * paths are supported ONLY when the backend can reserve missing parent trees
 * exclusively for this queue transaction set; otherwise return UNSUPPORTED
 * before any mutation. Root/native API discovery is not supplied here.
 *
 * Every operation is synchronous and bounded. A failing mutation may have
 * taken effect; the engine never retries it in that instance. acquire failure
 * must leave no lease; release closes all handles and reports uncertain close.
 * read_at/write_temp must check complete byte counts; read_at closes/checks
 * its handle before return. seal_temp closes/checks the writer and returns
 * the actual current identity. No symlinks/hardlink aliases may be followed.
 *
 * new_tx must durably allocate a globally non-reused nonzero transaction id.
 * journal records are exclusive-create, immutable slots (0..3), exact-sized,
 * under private backend metadata, indexed by bound roots + source path. Reads
 * return ABSENT only for ENOENT and CORRUPT for wrong length/trailing bytes.
 * journal_remove conditionally removes only records owned by the given tx.
 * A torn record is retained and blocks that item; no older-record fallback.
 *
 * prepare_temp creates exclusively if expected==NULL, otherwise truncates
 * only the EXACT identity passed, with its owner==tx. New temp metadata must
 * have a backend-established owner token==tx. write_temp requires that same
 * actual object+owner under the lease; source remains untouched. publish is
 * atomic, no-replace, conditional on the exact sealed temp identity; it keeps
 * that object's identity/revision/owner. remove_source is an atomic compare
 * and unlink using the EXACT source identity, never stat+unlink unlocked.
 *
 * sync_destination covers ALL preceding file content, journal, lengths,
 * renames and parent-directory metadata on the actual lower medium. Return
 * OK only for a verified strong barrier; weak/unknown/lower_barrier=false
 * MUST return PENDING_DURABILITY. Weak barriers allow a source-retaining copy
 * to publish, but can NEVER permit removal. No configurable permission bit
 * upgrades a weak barrier. sync_source has the same contract for deletion.
 * Protocol1's acknowledged corruption limitations are not repaired here.
 *
 * poll is read-only: OK, CANCELLED, LOW_BATTERY or an error. It must not
 * yield namespace ownership to other writers. No background threads or UI.
 */
struct pnnest_io {
    int (*acquire)(void *,uint32_t,struct pnnest_roots *);
    int (*release)(void *);
    int (*poll)(void *);
    int (*stat)(void *,uint32_t,const char *,const struct pnnest_token *,struct pnnest_metadata *);
    int (*new_tx)(void *,struct pnnest_token *);
    int (*journal_read)(void *,const char *,uint32_t,void *,uint32_t);
    int (*journal_create)(void *,const char *,uint32_t,const void *,uint32_t);
    int (*journal_remove)(void *,const char *,const struct pnnest_token *);
    int (*prepare_temp)(void *,const struct pnnest_token *,const struct pnnest_identity *,struct pnnest_metadata *);
    int (*write_temp)(void *,const struct pnnest_token *,const struct pnnest_token *,uint32_t,const void *,uint32_t);
    int (*seal_temp)(void *,const struct pnnest_token *,struct pnnest_metadata *);
    int (*read_at)(void *,uint32_t,const char *,const struct pnnest_token *,const struct pnnest_identity *,uint32_t,void *,uint32_t,uint32_t *);
    int (*publish)(void *,const char *,const struct pnnest_token *,const struct pnnest_identity *);
    int (*remove_source)(void *,const char *,const struct pnnest_identity *);
    int (*sync_destination)(void *);
    int (*sync_source)(void *);
};

struct pnnest_context {
    uint32_t active, faulted, phase, bytes_copied, weak_barrier;
    int result;
    uint8_t buffer[PNNEST_BUFFER_BYTES], record[PNNEST_RECORD_BYTES];
};

/* Zero initialize once per newly verified healthy filesystem instance.
 * Faulted contexts cannot be cleared to retry on the same uncertain mount.
 * Calls process/recover exactly one item. Source+target identities, fixed
 * journal metadata and a 1 KiB buffer bound memory independently of file or
 * queue size. No heap, dynamic recursion, background scanning or device I/O.
 * A never-present source with no intent causes ZERO mutations.
 * Completed transactions remove their own journal; all errors retain evidence.
 */
int pnnest_path_valid(const char *);
int pnnest_transfer(struct pnnest_context *,const struct pnnest_io *,void *,
                     uint32_t direction,const char *relative_path);
#endif
