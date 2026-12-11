/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_COMMIT31_H
#define PHOE_NEST_COMMIT31_H
#include <stdint.h>
struct pnnest_commit31_receipt {
    uint32_t state,epoch,descriptor,anchor_descriptor;
    uint32_t file,anchor_file,context,policy,file_flags;
    uint32_t flush_before,flush_after,completion_before,completion_after;
    uint32_t controller,nand;
    int32_t result;
};
/* Same physical resident volume as the independently retained container fd.
 * The caller owns the live namespace and checks power before requesting this
 * bounded commit. This does not authorize source deletion by itself. A fresh
 * zero receipt is required; failure cannot be retried against uncertain state.
 * The existing qualified public REL file flush commits its VOLUME transaction,
 * including preceding no-replace publication, followed by actual lower ready/
 * error completion. Exact post-rename model qualification is still required.
 */
int pnnest_commit31_file(struct pnnest_commit31_receipt *,int32_t fd,int32_t anchor,
    uint32_t epoch,int32_t (*lease)(void *,uint32_t),void *owner);
/* Separate full-volume metadata barrier for a current retained descriptor
 * pair. It acquires/releases the original REL context, calls the exact stock
 * full-commit helper with mask0 and verifies actual controller/NAND completion.
 * It accepts a genuinely readonly pair: public file-flush still requires its
 * original writer flag4. This grants NO publication or source-delete rights. */
int pnnest_commit31_volume(struct pnnest_commit31_receipt *,int32_t,int32_t,
    uint32_t,int32_t (*)(void *,uint32_t),void *);
/* Read-only current native descriptor identity. The original resolver's
 * acquired context is released with its checked public counterpart. Values
 * are valid only while the caller continuously owns that live descriptor. */
int pnnest_commit31_identity(int32_t fd,uint32_t identity[3]);
#endif
