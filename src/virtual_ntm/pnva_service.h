#ifndef PHOENIRVANA_VIRTUAL_SERVICE_H
#define PHOENIRVANA_VIRTUAL_SERVICE_H
#include "pnv_client.h"

/* Model/component development only. No MMIO, CP15, target transport, or boot
 * image patch. The caller supplies an already-bound PNV client and a bounded
 * guest buffer arena; the adapter never selects a physical NAND fallback. */
typedef struct {
    pnv_client *client;
    uint32_t guest_begin, guest_end, busy;
    int last_error;
} pnva_service;

/* Trusted caller must provide valid writable context objects. Initialization
 * rejects mutual aliases without modifying either invalidly aliased object.
 * For disjoint valid objects, failure invalidates a previous service binding.
 * Invalid initialization is not permission to reuse overlapping objects. */
int pnva_init(pnva_service *, pnv_client *, uint32_t guest_begin,
              uint32_t guest_end);
/* Recovered packet shape: request[0]=opcode, [2]=return, [3]=inline result,
 * [4]=32-bit guest argument pointer. Unlike the old handler, handle must be
 * the explicitly installed adapter context, not an arbitrary OS handle. */
int pnva_handler(pnva_service *handle, uint32_t request[5]);
int pnva_status(pnva_service *);
int pnva_sync(pnva_service *);

/* Pure codec entry points for independent ARM oracle comparisons. */
uint32_t pnva_ecc256(const uint8_t *);
uint32_t pnva_ecc512(const uint8_t *);
int pnva_check_ffx(uint8_t page[2112]);
#endif
