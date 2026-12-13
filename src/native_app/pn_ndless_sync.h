/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NDLESS_SYNC_H
#define PHOE_NDLESS_SYNC_H
#include "../save_service/cm24_file_io.h"
struct pnnd_sync_api {
    const struct cm24_file_api *files;
    int (*read)(void *,uint32_t,void *,uint32_t,uint32_t *);
    int (*poll)(void *);
    int (*lease)(void *);
    int (*prepare)(void *,const char *);
    int (*sync)(void *);
};
/* A trusted build supplies expected, never a file/request. Caller owns the
 * existing 1024-byte bounce and exclusive two-filesystem lease throughout.
 * Return PNNEST_OK (0) only after exact guest contents exist durably.
 * PNNEST_ABSENT is a distinct optional-resource miss, never success.
 * Other values are the existing Nest admission/I/O results. A failed write
 * keeps its staging file; uncertain publication requires the stop policy. */
int pnnd_sync_resource(const struct pnnd_sync_api *,void *,const char *,uint8_t *,
                       const struct pnsv_fingerprint *expected);
#endif
