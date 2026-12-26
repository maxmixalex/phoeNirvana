/* Firebird only. The expected bytes are supplied separately by the test.
 * Guest sectors are changed on the model's disposable copy-on-write image. */
#include "resident31.h"
#ifdef PNR_SELECT_DISK
#include "cx_disk_link.h"
#include "selection.h"
int bind_before_mapping(void) {
    return pn_cx_bind_named_disk((uint8_t*)0x12000000, pn_cx_layout.bytes, &pn_cx_layout,
                                 selected_disk, SELECTED_LAUNCHER, SELECTED_NAME);
}
#endif
#define RESULT ((volatile int32_t*)0x13310000)
#define EXPECT ((const uint8_t*)0x13320000)
static int32_t request(unsigned op, unsigned seq, unsigned lba, unsigned count) {
    struct pnr_request* r = (void*)pnr_configuration.request_ptr;
    r->magic = PNR_MAGIC;
    r->version = PNR_VERSION;
    r->op = op;
    r->epoch = pnr_configuration.epoch;
    r->lba = lba;
    r->count = count;
    r->payload = pnr_configuration.payload_ptr;
    r->sequence = seq;
    if (op > PNR_WRITE)
        r->lba = r->count = r->payload = 0;
    RESULT[0] = seq;
    unsigned slot = seq < 16 ? seq : 16;
    RESULT[slot] = pnr_service_entry(r);
    if (!RESULT[slot] && r->completed != r->count)
        RESULT[slot] = -200;
#ifdef PNR_SELECT_DISK
    /* Resolve the stock-created inbox from the separate, remounted volume. */
    if (!RESULT[slot] && op == PNR_INIT) {
        char disk[128], queue[128];
        if (!pn_cx_disk_paths(disk, queue, SELECTED_LAUNCHER, SELECTED_NAME))
            return RESULT[slot] = -201;
        unsigned n = 0;
        while (queue[n])
            ++n;
        queue[n - 1] = 0;
        uint8_t attr = 0;
        int rc = ((int32_t (*)(uint8_t*, const char*))PN_STOCK31_ATTRIBUTES)(&attr, queue);
        if (rc || (attr & 0x1eu) != 0x10u)
            return RESULT[slot] = rc ? rc : -202;
    }
#endif
    return RESULT[slot];
}
#ifdef PNR_EXTRACT
void run_test(void) {
    if (request(PNR_INIT, 1, 0, 0))
        return;
    unsigned total = pnr_configuration.identity.sectors;
    if (total > 8192)
        return;
    const uint32_t* data = (const uint32_t*)pnr_configuration.payload_ptr;
    uint32_t* out = (uint32_t*)0x20000000;
    unsigned seq = 2;
    for (unsigned lba = 0; lba < total; lba += 4) {
        unsigned count = total - lba;
        if (count > 4)
            count = 4;
        if (request(PNR_READ, seq++, lba, count))
            return;
        for (unsigned i = 0; i < count * 512; i++)
            *out++ = data[i];
        RESULT[17] = lba + count;
    }
    if (request(PNR_SHUTDOWN, seq, 0, 0))
        return;
    RESULT[0] = 100;
}
#else
static int32_t perform(unsigned op, unsigned seq) {
    return request(op, seq, 1, 4);
}
void run_test(void) {
    if (perform(PNR_INIT, 1) || perform(PNR_READ, 2))
        return;
    uint8_t* data = (uint8_t*)pnr_configuration.payload_ptr;
    for (unsigned i = 0; i < 8192; i++) {
        if (data[i] != EXPECT[i]) {
            RESULT[20] = (int32_t)i + 1;
            return;
        }
        data[i] ^= 0x63;
    }
    if (perform(PNR_WRITE, 3) || perform(PNR_SYNC, 4))
        return;
    for (unsigned i = 0; i < 8192; i++)
        data[i] = 0;
    if (perform(PNR_READ, 5))
        return;
    for (unsigned i = 0; i < 8192; i++) {
        if (data[i] != (EXPECT[i] ^ 0x63)) {
            RESULT[21] = (int32_t)i + 1;
            return;
        }
    }
    if (perform(PNR_SHUTDOWN, 6))
        return;
    RESULT[0] = 100;
}
#endif
