/* SPDX-License-Identifier: MIT */
#ifndef PN_SWITCH_READER_H
#define PN_SWITCH_READER_H
#include <stdint.h>

/* One bounded read on the already-mounted host REL. No native handle or
 * guest address survives an exchange. A zero-length request asks for size. */
enum {
    PNSW_READ = 10,
    PNSW_INVALID = -1,
    PNSW_MISSING = -2,
    PNSW_IO = -3,
    PNSW_BUSY = -4,
    PNSW_LOST = -5,
    PNSW_CLOSE = -6
};
struct pn_switch_request {
    char path[128];
    uint32_t offset, bytes, size;
    int32_t status;
    uint8_t data[8192 - 144];
};
_Static_assert(sizeof(struct pn_switch_request) == 8192, "shared sector buffer");
#define PNSW_HEADER ((uint32_t)__builtin_offsetof(struct pn_switch_request, data))

struct pnns_api;
typedef int (*pn_switch_lease)(void*, uint32_t);
/* Called under the resident's exclusive lease. The native buffer belongs to
 * the resident. A lost lease or uncertain close blocks further operations. */
int pnr_switch_read(struct pn_switch_request*, uint32_t, const char* active, const struct pnns_api*,
                    pn_switch_lease, void*, uint32_t epoch, uint8_t bounce[8192]);
int pnsg_switch_read(struct pn_switch_request*);
#endif
