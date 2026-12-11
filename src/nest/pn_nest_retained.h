/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_RETAINED_H
#define PHOE_NEST_RETAINED_H
#include "pn_nest_handoff.h"
#define PNNEST_RETAINED_ADDRESS 0x116d3dc0u
#define PNNEST_RETAINED_BYTES 576u
#define PNNEST_RETAINED_EPOCH 83u
#define PNNEST_RETAINED_MAGIC 0x434e4e50u
/* Owned by the bounded Boot module, separate from its mutable receipt.
 * A verified decoder fills the initially zero slot before any modern code.
 * The original boot context is temporary and is never read after entry.
 * Epoch binds the exact resident generation; CRC detects corruption, not
 * authority. Authority comes from the pinned pre-entry producer and target. */
struct pnnest_retained {
    uint32_t magic,version,bytes,epoch,source_crc,reserved,crc32,commit;
    struct pnnest_handoff handoff;
};
_Static_assert(sizeof(struct pnnest_retained)==PNNEST_RETAINED_BYTES,"retained Nest ABI");
int pnnest_retained_install(struct pnnest_retained *,uint32_t,
    const struct pnnest_handoff *,uint32_t,uint32_t,uint32_t);
int pnnest_retained_valid(const struct pnnest_retained *,uint32_t);
#endif
