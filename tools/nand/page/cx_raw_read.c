/* SPDX-License-Identifier: MIT
 * Physical reads for the original colour handhelds. The regular Ndless
 * read_nand ABI returns logical data and can skip bad blocks. Ask the
 * installed OS device for one physical page, with the spare bytes, using
 * the same request its logical reader makes before ECC correction.
 */
#include "raw_read.h"
#include <stddef.h>

struct raw_args {
    uint32_t reserved;
    uint8_t* data;
    uint32_t size, offset, flags;
    uint8_t ecc[16]; /* OS scratch for four 512-byte chunks. */
};
struct raw_request {
    uint32_t op, reserved, status, spare;
    struct raw_args* args;
    uint32_t tail[7];
};
_Static_assert(offsetof(struct raw_args, ecc) == 0x14, "read args ABI");
_Static_assert(offsetof(struct raw_request, args) == 0x10, "IO request ABI");
_Static_assert(PAGE_BYTES == 2048 + 64 && PAGE_COUNT == 1024 * 64, "device geometry");

/* Only code and data symbols differ between these two OS builds. Never
 * select on a serial number, a printed hardware revision or Ndless release. */
struct binding {
    uint32_t os_word, submit, acquire, driver, read_page, active, device;
};
static const struct binding cm31 = {0x102dc6b0, 0x100445ec, 0x1006c050, 0x1006ccf4,
                                    0x1006cab8, 0x10b02c54, 0x10a94f5c};
static const struct binding cx450 = {0x103b1860, 0x10057478, 0x1008c43c, 0x1008d154,
                                     0x1008cf18, 0x1135b134, 0x1128e678};
static inline uint32_t word(uintptr_t addr) {
    return *(volatile const uint32_t*)addr;
}

static int ready(const struct binding* b) {
    uint32_t d = b->device;
    if (word(0x10000020) != b->os_word || word(b->active) != d || word(d + 8) != b->acquire ||
        !word(d + 12) || word(d + 0x44) != b->driver)
        return -2;
    return 0;
}
static int check(const struct binding* b) {
    if (ready(b))
        return -2;
    uint32_t d = b->device;
    if (word(b->submit) != 0xe3500000 || word(b->acquire) != 0xe59f0000 ||
        word(b->acquire + 8) != d || word(b->driver) != 0xe3500000 ||
        word(b->driver + 8) != 0xe92d41f0 || word(b->read_page) != 0xe92d4070)
        return -1;
    if (word(d + 0x58) != 11 || word(d + 0x5c) != 64 || word(d + 0x60) != 64 ||
        word(d + 0x64) != 1024)
        return -2;
    return 0;
}

static int read_page(const struct binding* b, uint32_t page, uint8_t* data) {
    if (page >= PAGE_COUNT || !data || ((uintptr_t)data & 3u))
        return -3;
    if (ready(b))
        return -2;
    struct raw_args args = {.data = data, .size = PAGE_BYTES, .offset = page << 11};
    struct raw_request request = {.op = 0x3ec, .status = UINT32_MAX, .args = &args};
    void* device = ((void* (*)(void))(uintptr_t)b->acquire)();
    if ((uintptr_t)device != b->device)
        return -4;
    typedef int (*submit_fn)(void*, struct raw_request*);
    int rc = ((submit_fn)(uintptr_t)b->submit)(device, &request);
    if (rc)
        return -8;
    /* Both bound drivers copy main + spare before polling NAND STATUS bit 0.
     * Only this specific result means the transfer finished with a warning. */
    if (request.status == 0x80010001u)
        return 1;
    return request.status ? -9 : 0;
}

static int capture(const struct binding* b, uint32_t page, uint8_t* out, uint8_t* scratch) {
    uintptr_t a = (uintptr_t)out, s = (uintptr_t)scratch;
    if (!s || (s & 3u) || (a > s ? a - s : s - a) < PAGE_BYTES)
        return -3;
    int rc = read_page(b, page, out);
    if (rc <= 0)
        return rc;
    /* Only retry pages that reported a post-copy warning. Reissue the same
     * physical request with the same page number. Do not remap bad blocks,
     * regenerate spare bytes or guess the contents of a failed submission. */
    for (unsigned i = 0; i < PAGE_BYTES; ++i)
        scratch[i] = (uint8_t)~out[i];
    rc = read_page(b, page, scratch);
    if (rc < 0)
        return rc;
    for (unsigned i = 0; i < PAGE_BYTES; ++i) {
        if (out[i] != scratch[i]) {
            rc = read_page(b, page, out);
            return rc < 0 ? rc : 2;
        }
    }
    return 1;
}

int cm_raw_check(void) {
    return check(&cm31);
}
int cm_raw_read(uint32_t page, uint8_t out[PAGE_BYTES]) {
    int rc = read_page(&cm31, page, out);
    return rc > 0 ? -5 : rc;
}
int cm_raw_capture(uint32_t page, uint8_t out[PAGE_BYTES], uint8_t scratch[PAGE_BYTES]) {
    return capture(&cm31, page, out, scratch);
}
int cx_raw_check(void) {
    return check(&cx450);
}
int cx_raw_read(uint32_t page, uint8_t out[PAGE_BYTES]) {
    int rc = read_page(&cx450, page, out);
    return rc > 0 ? -5 : rc;
}
int cx_raw_capture(uint32_t page, uint8_t out[PAGE_BYTES], uint8_t scratch[PAGE_BYTES]) {
    return capture(&cx450, page, out, scratch);
}
