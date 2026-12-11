/* SPDX-License-Identifier: MIT
 * Faulting ordinary-file backend for the actual pnsc_transaction.c module.
 * This harness models cache/durable bytes, not a second transaction engine.
 */
#include "pnsc_transaction.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NSECT 12u
#define LOGICAL_BYTES (NSECT * PNST_SECTOR_BYTES)
#define FILE_BYTES (PNST_DATA_OFFSET + LOGICAL_BYTES)
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %u: %s\n", __LINE__, #x); exit(2); } } while (0)
enum { BEFORE, AFTER, PREFIX_ONE, PREFIX_HALF, PREFIX_LAST, SCATTER, EXACT_PREFIX };
struct media {
    unsigned char cache[FILE_BYTES], durable[FILE_BYTES];
    uint32_t size, durable_size, event, fail_at, mode, cut, through, failed;
    uint32_t capacity, weak_sync;
};
static struct media m, base, committed;
static struct pnst_context ctx;
static unsigned char uuid[16] = {0x51,0x33,0x74,0x78,1,2,3,4,5,6,7,8,9,10,11,12};
static unsigned char old_data[LOGICAL_BYTES], new_data[LOGICAL_BYTES];
static unsigned char a[8192], b[8192], payload[8192], readback[8192];
static unsigned cases;

static int event(struct media *f) {
    ++f->event;
    if (f->event != f->fail_at) return 0;
    f->failed = 1; return 1;
}
static uint32_t partial(const struct media *f, uint32_t bytes) {
    if (f->mode == BEFORE) return 0;
    if (f->mode == AFTER) return bytes;
    if (f->mode == PREFIX_ONE) return bytes ? 1 : 0;
    if (f->mode == PREFIX_LAST) return bytes ? bytes - 1u : 0;
    if (f->mode == EXACT_PREFIX) return f->cut < bytes ? f->cut : bytes;
    return bytes / 2u;
}
static int32_t rd(void *owner, uint32_t off, void *data, uint32_t bytes) {
    struct media *f = owner; int fail = event(f);
    CHECK(off <= f->size && bytes <= f->size - off);
    memcpy(data, f->cache + off, fail ? partial(f, bytes) : bytes);
    return fail ? -1 : 0;
}
static int32_t wr(void *owner, uint32_t off, const void *data, uint32_t bytes) {
    struct media *f = owner; int fail = event(f);
    CHECK(off <= f->size && bytes <= f->size - off);
    uint32_t n = fail ? partial(f, bytes) : bytes;
    memcpy(f->cache + off, data, n);
    if (f->through) memcpy(f->durable + off, data, n);
    return fail ? -1 : 0;
}
static int32_t barrier(void *owner) {
    struct media *f = owner; int fail = event(f);
    if (f->weak_sync) return 0; /* deliberately broken durability negative control */
    if (fail && f->mode == SCATTER) {
        for (uint32_t i = 0; i < f->size; ++i)
            if ((i / 32u) & 1u) f->durable[i] = f->cache[i];
        f->durable_size = f->size;
    } else {
        uint32_t n = fail ? partial(f, f->size) : f->size;
        memcpy(f->durable, f->cache, n);
        if (n) f->durable_size = f->size;
    }
    return fail ? -1 : 0;
}
static int32_t size_of(void *owner, uint32_t *bytes) {
    struct media *f = owner;
    if (event(f)) return -1;
    *bytes = f->size; return 0;
}
static int32_t resize_file(void *owner, uint32_t bytes) {
    struct media *f = owner; int fail = event(f);
    if (bytes > f->capacity || bytes > FILE_BYTES) return -1;
    f->size = fail ? partial(f, bytes) : bytes;
    if (f->through) f->durable_size = f->size;
    return fail ? -1 : 0;
}
static const struct pnst_io api = {rd, wr, barrier, size_of, resize_file};

static void reset_events(struct media *f) {
    f->event = 0; f->fail_at = 0; f->failed = 0; f->mode = BEFORE; f->cut = 0;
}
static void crash(struct media *f) {
    memcpy(f->cache, f->durable, FILE_BYTES); f->size = f->durable_size;
    reset_events(f); f->weak_sync = 0;
}
static void pattern(unsigned char *p, unsigned seed) {
    for (unsigned i = 0; i < 8192; ++i) p[i] = (unsigned char)(seed + i * 73u + i / 29u);
}
static void blank(struct media *f) {
    memset(f, 0, sizeof(*f)); f->capacity = FILE_BYTES;
}
static void seed(void) {
    blank(&m); pattern(a, 7); pattern(b, 29); pattern(payload, 81);
    CHECK(pnst_format(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    CHECK(pnst_write(&ctx, 10, 1, a, 2) == PNST_OK);
    CHECK(pnst_write(&ctx, 20, 7, b, 2) == PNST_OK);
    memset(old_data, 0, sizeof(old_data));
    memcpy(old_data + PNST_SECTOR_BYTES, a, 4096);
    memcpy(old_data + 7u * PNST_SECTOR_BYTES, b, 4096);
    memcpy(new_data, old_data, sizeof(new_data)); memcpy(new_data, payload, 8192);
    reset_events(&m); base = m;
}
static void check_data(const unsigned char *expected) {
    for (uint32_t i = 0; i < NSECT; i += 4) {
        CHECK(pnst_read(&ctx, i, readback, 4) == PNST_OK);
        CHECK(!memcmp(readback, expected + i * PNST_SECTOR_BYTES, 8192));
    }
    CHECK(!memcmp(m.durable + PNST_DATA_OFFSET, expected, LOGICAL_BYTES));
}
static void sticky(void) {
    unsigned event_before = m.event;
    CHECK(ctx.state == PNST_FAULT);
    CHECK(pnst_read(&ctx, 0, readback, 1) == PNST_STATE);
    CHECK(pnst_write(&ctx, 99, 0, payload, 1) == PNST_STATE);
    CHECK(pnst_sync(&ctx) == PNST_STATE);
    CHECK(pnst_close(&ctx) == PNST_STATE);
    CHECK(m.event == event_before);
}
static void open_base(void) {
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    reset_events(&m);
}
static void happy(void) {
    seed(); check_data(old_data);
    unsigned events = m.event;
    CHECK(pnst_write(&ctx, 19, 0, payload, 4) == PNST_STALE_TXID);
    CHECK(pnst_write(&ctx, 20, 0, payload, 4) == PNST_CONFLICT);
    CHECK(pnst_write(&ctx, 21, NSECT-1, payload, 2) == PNST_INVALID);
    CHECK(pnst_write(&ctx, 21, 0, payload, 5) == PNST_INVALID);
    CHECK(pnst_write(&ctx, 0, 0, payload, 1) == PNST_INVALID);
    CHECK(pnst_read(&ctx, 0, readback, 0) == PNST_INVALID);
    CHECK(pnst_read(&ctx, 0, &ctx, 1) == PNST_INVALID);
    CHECK(pnst_write(&ctx, 21, 0, &ctx, 1) == PNST_INVALID);
    CHECK(m.event == events);
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK);
    CHECK(ctx.generation == 3 && ctx.last_txid == 30);
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_ALREADY_COMMITTED);
    check_data(new_data);
    /* Drop the successful reply, recreate the context, and repeat the request. */
    crash(&m); memset(&ctx, 0xa5, sizeof(ctx));
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_ALREADY_COMMITTED);
    check_data(new_data);
    CHECK(pnst_close(&ctx) == PNST_OK);
    CHECK(pnst_read(&ctx, 0, readback, 1) == PNST_STATE);
    for (unsigned n = 0; n < 4; ++n) {
        crash(&m); CHECK(pnst_open(&ctx, &api, &m, ctx.uuid, NSECT) == PNST_OK);
        check_data(new_data);
    }
    CHECK(pnst_context_bytes() == sizeof(ctx) && sizeof(ctx) <= 8192);
    ++cases;
}

static void fault_case(unsigned at, unsigned mode, unsigned through, unsigned cut) {
    m = base; m.through = through; open_base();
    m.fail_at = at; m.mode = mode; m.cut = cut;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_IO);
    CHECK(m.failed); sticky(); crash(&m);
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    CHECK(ctx.last_txid == 20 || ctx.last_txid == 30);
    check_data(ctx.last_txid == 30 ? new_data : old_data);
    int already = ctx.last_txid == 30;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) ==
          (already ? PNST_ALREADY_COMMITTED : PNST_OK));
    check_data(new_data);
    crash(&m); CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    CHECK(ctx.last_txid == 30); check_data(new_data); ++cases;
}
static void faults(void) {
    seed(); open_base(); CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK);
    unsigned events = m.event;
    CHECK(events == 17);
    for (unsigned through = 0; through < 2; ++through)
        for (unsigned at = 1; at <= events; ++at)
            for (unsigned mode = BEFORE; mode <= SCATTER; ++mode)
                fault_case(at, mode, through, 0);
    /* Every byte boundary of a torn journal descriptor, including complete
     * descriptor persisted but failed syscall/commit reply. */
    for (unsigned cut = 0; cut <= PNST_SECTOR_BYTES; ++cut)
        fault_case(3, EXACT_PREFIX, 1, cut);
    /* Every prefix around descriptor fields in a failed durability barrier. */
    for (unsigned cut = 0; cut <= 80; ++cut)
        fault_case(4, EXACT_PREFIX, 0, PNST_SECTOR_BYTES + PNST_SLOT_BYTES + cut);
}

static void recovery(void) {
    seed(); open_base(); m.fail_at = 17; m.mode = BEFORE;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_IO); crash(&m);
    /* Journal is durable but data application is entirely absent. */
    CHECK(!memcmp(m.durable + PNST_DATA_OFFSET, old_data, LOGICAL_BYTES));
    committed = m;
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    unsigned events = m.event; CHECK(events == 17);
    for (unsigned through = 0; through < 2; ++through) {
        for (unsigned at = 1; at <= events; ++at) {
            for (unsigned mode = BEFORE; mode <= SCATTER; ++mode) {
                m = committed; m.through = through;
                for (unsigned repeat = 0; repeat < 3; ++repeat) {
                    m.fail_at = at; m.mode = mode;
                    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_IO);
                    CHECK(m.failed); sticky(); crash(&m);
                }
                CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
                CHECK(ctx.last_txid == 30 && ctx.generation == 3);
                check_data(new_data); ++cases;
            }
        }
    }
}

static void corruption(void) {
    seed(); open_base(); CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK);
    committed = m;
    /* Latest committed payload invalid: never fall back to old tx20. */
    for (unsigned pos = 0; pos < 8192; pos += 127) {
        m = committed;
        unsigned offset = PNST_SECTOR_BYTES + PNST_SLOT_BYTES + PNST_SECTOR_BYTES + pos;
        m.durable[offset] ^= 0x80; crash(&m);
        CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_CORRUPT);
        sticky(); ++cases;
    }
    m = committed; m.durable[32] ^= 1; crash(&m);
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_CORRUPT); sticky(); ++cases;
    m = committed; crash(&m); unsigned char wrong[16]; memcpy(wrong, uuid, 16); wrong[0] ^= 1;
    CHECK(pnst_open(&ctx, &api, &m, wrong, NSECT) == PNST_IDENTITY); sticky(); ++cases;
    m = committed; crash(&m);
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT+1) == PNST_IDENTITY); sticky(); ++cases;
    m = committed; m.durable_size -= PNST_SECTOR_BYTES; crash(&m);
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_CAPACITY); sticky(); ++cases;
    m = committed; memset(m.durable + PNST_SECTOR_BYTES, 0x55, PNST_SECTOR_BYTES);
    memset(m.durable + PNST_SECTOR_BYTES + PNST_SLOT_BYTES, 0x55, PNST_SECTOR_BYTES); crash(&m);
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_CORRUPT); sticky(); ++cases;
    /* Pending tx30 has replaced stale tx10 payload but NOT its descriptor.
     * Latest tx20 is complete, so this is a recoverable interruption. */
    m = base; open_base(); m.fail_at = 3; m.mode = BEFORE;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_IO); crash(&m);
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    CHECK(ctx.last_txid == 20); check_data(old_data); ++cases;
}

static void creation(void) {
    blank(&m); CHECK(pnst_format(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    unsigned events = m.event;
    for (unsigned through = 0; through < 2; ++through) {
        for (unsigned at = 1; at <= events; ++at) {
            for (unsigned mode = BEFORE; mode <= SCATTER; ++mode) {
                blank(&m); m.through = through; m.fail_at = at; m.mode = mode;
                int result = pnst_format(&ctx, &api, &m, uuid, NSECT);
                CHECK(result == PNST_IO); CHECK(m.failed); sticky(); crash(&m);
                result = pnst_open(&ctx, &api, &m, uuid, NSECT);
                if (result == PNST_OK) {
                    CHECK(ctx.generation == 0 && ctx.last_txid == 0);
                    memset(old_data, 0, sizeof(old_data)); check_data(old_data);
                } else CHECK(result == PNST_CAPACITY || result == PNST_CORRUPT);
                ++cases;
            }
        }
    }
    seed(); m = base; reset_events(&m);
    CHECK(pnst_format(&ctx, &api, &m, uuid, NSECT) == PNST_STATE);
    CHECK(!memcmp(m.durable, base.durable, FILE_BYTES)); ++cases;
    blank(&m); m.capacity = FILE_BYTES-1;
    CHECK(pnst_format(&ctx, &api, &m, uuid, NSECT) == PNST_IO); sticky(); ++cases;
    blank(&m);
    CHECK(pnst_format(&ctx, &api, &m, uuid, 0) == PNST_CAPACITY);
    CHECK(pnst_format(&ctx, &api, &m, uuid, PNST_MAX_SECTORS+1) == PNST_CAPACITY);
    CHECK(!m.event); CHECK(!pnst_required_bytes(0));
    CHECK(pnst_required_bytes(PNST_MAX_SECTORS) <= 0x7fffffffu);
    CHECK(!pnst_required_bytes(PNST_MAX_SECTORS+1)); ++cases;
}
static void weak(void) {
    seed(); m = base; open_base(); m.weak_sync = 1;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK);
    crash(&m); CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    CHECK(ctx.last_txid == 20); check_data(old_data); ++cases;
}
int main(int argc, char **argv) {
    const char *suite = argc > 1 ? argv[1] : "all";
    if (!strcmp(suite,"all") || !strcmp(suite,"happy")) happy();
    if (!strcmp(suite,"all") || !strcmp(suite,"faults")) faults();
    if (!strcmp(suite,"all") || !strcmp(suite,"recovery")) recovery();
    if (!strcmp(suite,"all") || !strcmp(suite,"corruption")) corruption();
    if (!strcmp(suite,"all") || !strcmp(suite,"creation")) creation();
    if (!strcmp(suite,"all") || !strcmp(suite,"weak")) weak();
    CHECK(cases);
    printf("{\"suite\":\"%s\",\"cases\":%u,\"context_bytes\":%u,\"status\":\"PASS\","
           "\"physical_execution\":false,\"backend\":\"faulting ordinary-file byte model\"}\n",
           suite, cases, pnst_context_bytes());
    return 0;
}
