/* SPDX-License-Identifier: MIT */
#ifndef PN_RESOURCE_PREPARE_H
#define PN_RESOURCE_PREPARE_H
#include <stdint.h>

#define PNRS_HEADER_BYTES 1024u
#define PNRS_SCRATCH_BYTES 4096u
enum pn_resource_result {
    PN_RESOURCE_OK = 0,
    PN_RESOURCE_PATH,
    PN_RESOURCE_EXISTING,
    PN_RESOURCE_SOURCE,
    PN_RESOURCE_TEMP,
    PN_RESOURCE_WRITE,
    PN_RESOURCE_READBACK,
    PN_RESOURCE_RENAME,
    PN_RESOURCE_CLEANUP,
    PN_RESOURCE_EMBED_EXISTING,
    PN_RESOURCE_EMBED_SOURCE,
    PN_RESOURCE_EMBED_TEMP,
    PN_RESOURCE_EMBED_WRITE,
    PN_RESOURCE_EMBED_READBACK,
    PN_RESOURCE_EMBED_RENAME,
    PN_RESOURCE_EMBED_CLEANUP
};
/* Scratch is caller-owned and at least PNRS_SCRATCH_BYTES bytes. No allocation
 * or raw NAND operation occurs. The original source document is retained. */
int pn_prepare_resource(const char *program, uint8_t *scratch,
                        uint32_t expected_bytes, const uint8_t expected_sha[32]);
/* Exact outer resource, then exact STORED member, using the same scratch. */
int pn_prepare_direct_i_resources(const char *program, uint8_t *scratch,
                                  uint32_t expected_bytes,
                                  const uint8_t expected_sha[32]);
const char *pn_resource_error(int result);
#endif
