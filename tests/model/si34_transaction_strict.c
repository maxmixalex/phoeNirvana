/* SPDX-License-Identifier: MIT
 * Exercise the production strict recovery policy using the preserved ordinary
 * file fault backend. The legacy engine runs only the explicit negative
 * control below. No mirrored draft, device model, firmware or NAND is used.
 */
#define main legacy_control_main
#include "si3_transaction.c"
#undef main

static unsigned writes, syncs, strict_rejections, strict_recoveries;
static struct media before_open;
static int32_t observed_write(void *owner, uint32_t off, const void *p, uint32_t n) {
    ++writes; return wr(owner, off, p, n);
}
static int32_t observed_sync(void *owner) { ++syncs; return barrier(owner); }
static const struct pnst_io strict_api = {rd, observed_write, observed_sync, size_of, resize_file};
static int32_t strict_open(void) {
    before_open = m; writes = syncs = 0;
    return pnst_open_strict(&ctx, &strict_api, &m, uuid, NSECT);
}
static void unchanged_rejection(void) {
    CHECK(!writes && !syncs);
    CHECK(m.size == before_open.size && m.durable_size == before_open.durable_size);
    CHECK(!memcmp(m.cache, before_open.cache, FILE_BYTES));
    CHECK(!memcmp(m.durable, before_open.durable, FILE_BYTES));
    sticky(); ++strict_rejections;
}
static void strict_happy(void) {
    blank(&m); CHECK(pnst_format_strict(&ctx, &strict_api, &m, uuid, NSECT) == PNST_OK);
    CHECK(ctx.generation == 1 && ctx.last_txid == 1 && ctx.slot == 1);
    memset(old_data, 0, sizeof(old_data)); check_data(old_data);
    crash(&m); CHECK(strict_open() == PNST_OK); check_data(old_data);
    pattern(payload, 43);
    CHECK(pnst_write(&ctx, 2, 0, payload, 4) == PNST_OK);
    CHECK(pnst_write(&ctx, 2, 0, payload, 4) == PNST_ALREADY_COMMITTED);
    memcpy(old_data, payload, sizeof(payload));
    for (unsigned repeat = 0; repeat < 4; ++repeat) {
        crash(&m); CHECK(strict_open() == PNST_OK);
        CHECK(ctx.last_txid == 2); check_data(old_data);
    }
    CHECK(pnst_close(&ctx) == PNST_OK); ++cases;
    /* Generation-zero-only media is ambiguous, even if all zeros look new. */
    blank(&m); CHECK(pnst_format(&ctx, &api, &m, uuid, NSECT) == PNST_OK);
    crash(&m); CHECK(strict_open() == PNST_CORRUPT); unchanged_rejection(); ++cases;
}
static void strict_fault_case(unsigned at, unsigned mode, unsigned through, unsigned cut) {
    m = base; m.through = through;
    CHECK(strict_open() == PNST_OK); reset_events(&m);
    m.fail_at = at; m.mode = mode; m.cut = cut;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_IO);
    CHECK(m.failed); sticky(); crash(&m);
    int32_t result = strict_open();
    if (result == PNST_CORRUPT) {
        unchanged_rejection();
        crash(&m); CHECK(strict_open() == PNST_CORRUPT); unchanged_rejection();
    } else {
        CHECK(result == PNST_OK);
        CHECK(ctx.last_txid == 20 || ctx.last_txid == 30);
        check_data(ctx.last_txid == 30 ? new_data : old_data);
        int already = ctx.last_txid == 30;
        CHECK(pnst_write(&ctx, 30, 0, payload, 4) == (already ? PNST_ALREADY_COMMITTED : PNST_OK));
        check_data(new_data); crash(&m);
        CHECK(strict_open() == PNST_OK && ctx.last_txid == 30);
        check_data(new_data); ++strict_recoveries;
    }
    ++cases;
}
static void strict_faults(void) {
    seed(); CHECK(strict_open() == PNST_OK); reset_events(&m);
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK);
    unsigned events = m.event; CHECK(events == 17);
    for (unsigned through = 0; through < 2; ++through)
        for (unsigned at = 1; at <= events; ++at)
            for (unsigned mode = BEFORE; mode <= SCATTER; ++mode)
                strict_fault_case(at, mode, through, 0);
    for (unsigned cut = 0; cut <= PNST_SECTOR_BYTES; ++cut)
        strict_fault_case(3, EXACT_PREFIX, 1, cut);
    for (unsigned cut = 0; cut <= 80; ++cut)
        strict_fault_case(4, EXACT_PREFIX, 0, PNST_SECTOR_BYTES + PNST_SLOT_BYTES + cut);
    CHECK(strict_rejections > 0 && strict_recoveries > 0);
}
static void strict_corruption(void) {
    seed(); CHECK(strict_open() == PNST_OK);
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK); committed = m;
    for (unsigned slot = 0; slot < 2; ++slot) {
        unsigned off = PNST_SECTOR_BYTES + slot * PNST_SLOT_BYTES;
        for (unsigned at = 0; at < PNST_SECTOR_BYTES; ++at) {
            m = committed; m.durable[off + at] ^= 0x80; crash(&m);
            CHECK(strict_open() == PNST_CORRUPT); unchanged_rejection(); ++cases;
        }
        m = committed; memset(m.durable + off, 0, PNST_SECTOR_BYTES); crash(&m);
        CHECK(strict_open() == PNST_CORRUPT); unchanged_rejection(); ++cases;
    }
    for (unsigned at = 0; at < PNST_MAX_PAYLOAD_BYTES; at += 127) {
        m = committed;
        m.durable[2 * PNST_SECTOR_BYTES + PNST_SLOT_BYTES + at] ^= 1; crash(&m);
        CHECK(strict_open() == PNST_CORRUPT); unchanged_rejection(); ++cases;
    }
}
static void strict_recovery(void) {
    seed(); CHECK(strict_open() == PNST_OK); reset_events(&m);
    m.fail_at = 17; m.mode = BEFORE;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_IO); crash(&m); committed = m;
    CHECK(!memcmp(m.durable + PNST_DATA_OFFSET, old_data, LOGICAL_BYTES));
    CHECK(strict_open() == PNST_OK); unsigned events = m.event; CHECK(events == 17);
    for (unsigned through = 0; through < 2; ++through)
        for (unsigned at = 1; at <= events; ++at)
            for (unsigned mode = BEFORE; mode <= SCATTER; ++mode) {
                m = committed; m.through = through;
                for (unsigned repeat = 0; repeat < 3; ++repeat) {
                    m.fail_at = at; m.mode = mode;
                    CHECK(strict_open() == PNST_IO); CHECK(m.failed); sticky(); crash(&m);
                }
                CHECK(strict_open() == PNST_OK && ctx.last_txid == 30);
                check_data(new_data); ++cases;
            }
}
static void strict_creation(void) {
    blank(&m); CHECK(pnst_format_strict(&ctx, &strict_api, &m, uuid, NSECT) == PNST_OK);
    unsigned events = m.event;
    for (unsigned through = 0; through < 2; ++through)
        for (unsigned at = 1; at <= events; ++at)
            for (unsigned mode = BEFORE; mode <= SCATTER; ++mode) {
                blank(&m); m.through = through; m.fail_at = at; m.mode = mode;
                CHECK(pnst_format_strict(&ctx, &strict_api, &m, uuid, NSECT) == PNST_IO);
                CHECK(m.failed); sticky(); crash(&m);
                int32_t result = strict_open();
                if (result == PNST_OK) {
                    CHECK(ctx.generation == 1 && ctx.last_txid == 1);
                    memset(old_data, 0, sizeof(old_data)); check_data(old_data);
                } else {
                    CHECK(result == PNST_CAPACITY || result == PNST_CORRUPT);
                    unchanged_rejection();
                }
                ++cases;
            }
    blank(&m); m.capacity = FILE_BYTES - 1;
    CHECK(pnst_format_strict(&ctx, &strict_api, &m, uuid, NSECT) == PNST_IO); sticky(); ++cases;
    blank(&m); CHECK(pnst_format_strict(&ctx, &strict_api, &m, uuid, NSECT) == PNST_OK);
    before_open = m;
    CHECK(pnst_format_strict(&ctx, &strict_api, &m, uuid, NSECT) == PNST_STATE);
    CHECK(!memcmp(m.durable, before_open.durable, FILE_BYTES)); ++cases;
}
static void negative_controls(void) {
    /* Actual counterexample: tx30 overwrites tx20's logical sectors. One
     * damaged latest descriptor makes legacy open actively restore OLD data. */
    seed(); CHECK(pnst_write(&ctx, 30, 7, payload, 2) == PNST_OK); committed = m;
    m.durable[PNST_SECTOR_BYTES + PNST_SLOT_BYTES] ^= 1; crash(&m);
    CHECK(strict_open() == PNST_CORRUPT); unchanged_rejection();
    CHECK(!memcmp(m.durable + PNST_DATA_OFFSET + 7 * PNST_SECTOR_BYTES, payload, 4096));
    CHECK(pnst_open(&ctx, &api, &m, uuid, NSECT) == PNST_OK && ctx.last_txid == 20);
    CHECK(!memcmp(m.durable + PNST_DATA_OFFSET + 7 * PNST_SECTOR_BYTES, b, 4096)); ++cases;
    /* A lying sync still invalidates ACK semantics. Strict parsing cannot
     * distinguish a completely lost write from a transaction never started. */
    seed(); CHECK(strict_open() == PNST_OK); m.weak_sync = 1;
    CHECK(pnst_write(&ctx, 30, 0, payload, 4) == PNST_OK);
    crash(&m); CHECK(strict_open() == PNST_OK && ctx.last_txid == 20);
    check_data(old_data); ++cases;
}
int main(int argc, char **argv) {
    CHECK(argc == 2);
    if (!strcmp(argv[1], "happy")) strict_happy();
    else if (!strcmp(argv[1], "faults")) strict_faults();
    else if (!strcmp(argv[1], "corruption")) strict_corruption();
    else if (!strcmp(argv[1], "recovery")) strict_recovery();
    else if (!strcmp(argv[1], "creation")) strict_creation();
    else if (!strcmp(argv[1], "negative")) negative_controls();
    else return 2;
    printf("{\"status\":\"PASS\",\"suite\":\"%s\",\"cases\":%u,"
           "\"corruption_stops_without_write_or_sync\":%u,\"valid_fault_recoveries\":%u,"
           "\"context_bytes\":%u,\"physical_execution\":false}\n",
           argv[1], cases, strict_rejections, strict_recoveries, pnst_context_bytes());
    return 0;
}
