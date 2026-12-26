/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_STORAGE_H
#define PN_CX_STORAGE_H
#include "pn_cx_disk.h"
#include "pn_live_vfs.h"

enum pnl_cx_error { PNL_CX_DISK = -5320, PNL_CX_BUSY = -5321, PNL_CX_MEDIA = -5322 };

enum { PNL_CX_OWNED = 7 };

/* Bind an inactive stock RAM copy, close A and sample media completion.
 * Stock rollback via pnl_live_restore is legal until the caller commits
 * the transfer. Rebuild the staged copy after a successful rollback. */
int32_t pnl_cx_detach(struct pnl_live_context* live, uint8_t* pages, uint32_t bytes,
                      const struct pn_cx_binding* layout, const char* launcher, const char* name,
                      uint8_t scratch[2048], uint32_t* sectors);

/* The named volume is selected while stock REL still owns the disk.
 * On success live.stage is PNL_CX_OWNED, the stock task is frozen and
 * returning through the saved stock VFS objects is no longer possible.
 * A returned failure leaves the volume attached and the template unchanged. */
int32_t pnl_cx_take_storage(struct pnl_live_context* live, uint8_t* pages, uint32_t bytes,
                            const struct pn_cx_binding* layout, const char* launcher,
                            const char* name, uint8_t scratch[2048]);
#endif
