/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_HANDOFF_H
#define PHOE_NEST_HANDOFF_H
#include <stdint.h>
#include <stddef.h>
#ifndef PNNEST_STOCK_SIGNATURE
#ifdef PNNS_REL_PROFILE
#define PNNEST_STOCK_SIGNATURE PNNS_REL_PROFILE
#else
#define PNNEST_STOCK_SIGNATURE 0x102dc6b0u
#endif
#endif
/* Stock launcher adapter; the paths already come from the selected native mount. */
struct pnnest_handoff;
int pnnest_handoff_native_paths(struct pnnest_handoff *,const char *,const char *);
#define PNNEST_HANDOFF_MAGIC 0x524e4e50u
#define PNNEST_HANDOFF_VERSION 2u
#define PNNEST_HANDOFF_OFFSET 0x4e0u
#define PNNEST_HANDOFF_BYTES 0x220u
#define PNNEST_BOOT_CONTEXT_BYTES 0x700u
#define PNNEST_HANDOFF_DRAM 0x118005e0u
struct pnnest_handoff {
    uint32_t magic,version,bytes,context_bytes,stock_signature,reserved,crc32,commit;
    char launcher_queue[256],host_documents[256];
};
_Static_assert(sizeof(struct pnnest_handoff)==PNNEST_HANDOFF_BYTES,"Nest handoff extent");
_Static_assert(offsetof(struct pnnest_handoff,launcher_queue)==32,"Nest root offset");
int pnnest_launcher_queue(const char *,char out[256]);
/* Pure capture/validation. Output may not overlap either source string;
 * strings are canonical absolute POSIX paths from original argv/getter.
 * Existing first0x4e0 context bytes are never touched. Caller provides the
 * total context extent, which must exactly match the new combined build ABI.
 * CRC detects accidental corruption, not authenticity/physical durability. */
/* Actual pinned CM3.1 producer. Calls Documents getter10005d40, canonical
 * converter10368888, currentdrive1036a0e8 and mountresolver1036d4bc, then checks
 * the real mount table and matching live REL drive handle, independently of
 * the canonicalizer's logical A: index. reserved=1 records native roots. */
int pnnest_handoff_capture_native(struct pnnest_handoff *,uint32_t,const char *,uint32_t);
/* Pre-guest decoder only. The caller separately proves this exact physical
 * span maps to the matched capsule's private authority symbol. Requires a
 * zero528-byte target, non-overlap and native-root capture; does not execute
 * native OS APIs. Version2 additionally authorizes only the fixed read-only
 * launcher-parent/boot/<record>/ndless/ndless_resources.tns resource, never its directory
 * or an arbitrary sibling. This is never a gateway root-setting operation. */
int pnnest_handoff_install_authority(const struct pnnest_handoff *,uint32_t,
    uint32_t,void *,uint32_t,uint32_t);
int pnnest_handoff_capture(struct pnnest_handoff *,uint32_t context_bytes,
    const char *argv0,const char *actual_host_documents,uint32_t stock_signature);
int pnnest_handoff_valid(const struct pnnest_handoff *,uint32_t context_bytes,uint32_t stock_signature);
#endif
