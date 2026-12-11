/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_SAVE_PUBLISH_H
#define PHOE_CM24_SAVE_PUBLISH_H
#include "cm24_file_io.h"
#include "cm24_namespace.h"
#include "cm24_log_pause.h"
#include "cm24_fs_sync.h"

enum pnsp_result {
    PNSP_OK=0,PNSP_PATH=-5801,PNSP_CONTEXT=-5802,PNSP_LOCKED=-5803,
    PNSP_PAUSE=-5804,PNSP_LEASE=-5805,PNSP_RECOVER=-5806,
    PNSP_TEMP=-5807,PNSP_SERIALIZE=-5808,PNSP_PUBLISH=-5809,
    PNSP_RELEASE=-5810,PNSP_RESUME=-5811,PNSP_CWD_CHANGED=-5812
};
struct pnsp_paths {
    char documents[PNSV_PATH_BYTES],cwd[PNSV_PATH_BYTES];
    char target[PNSV_PATH_BYTES],directory[PNSV_PATH_BYTES];
    char temporary[PNSV_PATH_BYTES],journal[PNSV_PATH_BYTES];
};
struct pnsp_cm24_receipt {
    uint32_t magic,attempt,busy,faulted,stage,task,document,previous_modified;
    uint32_t native_error_bits,temp_reserved,serialization_called,publication_complete;
    int32_t result,native_last_status,serializer_status,recovery_status,publication_status;
    int32_t lease_status,release_status,pause_status,resume_status;
    int32_t terminal_preemption_before;
    uint32_t terminal_irq_masks;
    struct pnsp_paths paths;
    struct pnlog_cm24_receipt logger;
    struct pnns_cm24_lease lease;
    struct pnfs_cm24_receipt sync;
    struct cm24_file_owner files;
};
extern struct pnsp_cm24_receipt pnsp_cm24;

/* Separate diagnostic object; the original publication receipt ABI is kept.
 * Sources are observed at exact writer checks, not supplied by UI callers. */
enum pnsp_serializer_source {
    PNSP_ARCHIVE_OOM=1u, PNSP_XML_OBJECT_OOM=2u, PNSP_XML_BUFFER_OOM=4u,
    PNSP_PAGE_OBJECT_OOM=8u, PNSP_BUFFER_INIT=16u, PNSP_DEFLATE_INIT=32u,
    PNSP_CRYPTO_INIT=64u, PNSP_MEMBER_INIT=128u, PNSP_CONTENT=256u,
    PNSP_XML_FORMAT=512u, PNSP_ARCHIVE_OPEN=1024u, PNSP_ARCHIVE_OWNERSHIP=2048u
};
struct pnsp_serializer_receipt {
    uint32_t attempt,failure_sources,archive_open_calls,archive_opened;
    uint32_t archive,file,path_matches_reserved,archive_close_calls;
    int32_t ferror_before,flush_status,ferror_after,close_status;
    uint32_t fflush_calls,fclose_calls,archive_freed,close_complete;
    uint32_t dirty_native_return,dirty_after_restore,temporary_removed,retry_eligible;
    int32_t cleanup_status;
};
extern struct pnsp_serializer_receipt pnsp_serializer;
struct pnsp_staging_receipt {
    uint32_t reservation_released,serialization_without_lease,publication_lease_acquired;
    int32_t original_status,observed_new_status,publication_old_status,publication_new_status;
    struct pnsv_fingerprint original,observed_new;
};
extern struct pnsp_staging_receipt pnsp_staging;
void pn34_save_note_source(uint32_t source);
void *pn34_checked_archive_open(const char *,const char *);

/* Pure bounded path construction. Native callers supply actual Documents,
 * cwd and requested name; aliases and paths outside Documents are rejected.
 * This function neither changes cwd nor supplies namespace ownership. */
int pnsp_resolve_paths(struct pnsp_paths *,const char *,const char *,const char *);
int pn34_save_guard(void *document,const char *filename);
void pn34_save_note_error(uint32_t reason,int32_t status);
/* Named stop point for unknown close/sync/lease ownership. It performs no
 * further filesystem calls and cannot return into the ordinary writer. */
__attribute__((noreturn)) void pnsp_cm24_terminal(void);
#endif
