/* SPDX-License-Identifier: MIT
 * Link in place of stock stdio only during the switch preparation window.
 * There is no write path and no native handle in launcher memory. The plan
 * reader nests its system/runtime reads inside the guest catalog stream.
 */
#include "pn_switch_io.h"
#include "../resident/pn_switch_reader.h"

struct stream {
    char path[128];
    uint32_t size, offset;
    int open, error;
};
static struct stream files[3];
static struct pn_switch_request request;
static int busy, uncertain, error;

int pn_switch_idle(void) {
    if (busy || uncertain)
        return 0;
    for (unsigned i = 0; i < sizeof(files) / sizeof(*files); ++i)
        if (files[i].open)
            return 0;
    return 1;
}
volatile int* pn_errno_addr(void) {
    return &error;
}

static int fetch(struct stream* f, uint32_t bytes) {
    if (busy || uncertain)
        return PNSW_BUSY;
    busy = 1;
    for (unsigned i = 0; i < sizeof(request.path); ++i)
        request.path[i] = f->path[i];
    request.offset = f->offset;
    request.bytes = bytes;
    request.size = f->size;
    request.status = PNSW_INVALID;
    int transport = pnsg_switch_read(&request);
    if (transport || request.status == PNSW_CLOSE || request.status == PNSW_LOST)
        uncertain = 1;
    busy = 0;
    if (uncertain || (bytes && request.size != f->size && !request.status))
        return PNSW_IO;
    return request.status;
}

void* pn_fopen(const char* path, const char* mode) {
    error = 5;
    if (!path || !mode || mode[0] != 'r' || mode[1] != 'b' || mode[2] || busy || uncertain)
        return 0;
    unsigned n = 0;
    while (n < sizeof(request.path) && path[n])
        ++n;
    if (!n || n == sizeof(request.path))
        return 0;
    for (unsigned i = 0; i < sizeof(files) / sizeof(*files); ++i) {
        struct stream* f = &files[i];
        if (f->open)
            continue;
        for (unsigned j = 0; j < sizeof(f->path); ++j)
            f->path[j] = j < n ? path[j] : 0;
        f->open = 1;
        f->size = f->offset = f->error = 0;
        int status = fetch(f, 0);
        if (status || request.size > INT32_MAX) {
            if (status == PNSW_MISSING)
                error = 2;
            f->open = 0;
            return 0;
        }
        f->size = request.size;
        error = 0;
        return f;
    }
    return 0;
}
int pn_fclose(void* file) {
    struct stream* f = file;
    if (!f || !f->open || busy)
        return -1;
    f->open = 0;
    return uncertain || f->error ? -1 : 0;
}
int pn_ferror(void* file) {
    struct stream* f = file;
    return !f || !f->open || f->error || uncertain;
}
int pn_fseek(void* file, long offset, int origin) {
    struct stream* f = file;
    if (busy || pn_ferror(f) || origin || offset < 0 || (unsigned long)offset > f->size)
        return -1;
    f->offset = (uint32_t)offset;
    return 0;
}
uint32_t pn_fread(void* dst, uint32_t unit, uint32_t items, void* file) {
    struct stream* f = file;
    if (busy || pn_ferror(f) || !unit || !items)
        return 0;
    if (!dst || items > UINT32_MAX / unit) {
        f->error = 1;
        return 0;
    }
    uint32_t n = unit * items, done = 0;
    if (n > f->size - f->offset)
        n = f->size - f->offset;
    while (done < n) {
        uint32_t count = n - done;
        if (count > sizeof(request.data))
            count = sizeof(request.data);
        if (fetch(f, count)) {
            f->error = 1;
            break;
        }
        for (uint32_t i = 0; i < count; ++i)
            ((uint8_t*)dst)[done + i] = request.data[i];
        f->offset += count;
        done += count;
    }
    return done / unit;
}
