/* Host-only passive observation of the original CM allocator. No guest writes.
 * Include before io_timer_event; call pnsi_observe_heap(guest_now_ns()).
 *
 * Exact raw SHA256 84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc:
 * pool-create 0x103a92b8 stores DYNA magic at +0x14, name +0x18,
 * base +0x20, size +0x24 and available +0x2c. Its literals at
 * 0x103a93fc/0x103a9400 identify list head 0x11486a68/count 0x11486a5c.
 * Allocation 0x103a96e4..f4 subtracts available; free 0x103a91b0..b8
 * adds available. See verify_si2_runtime_state.py's pinned disassembly.
 *
 * These are observed minima at one-second guest-time sample intervals, NOT
 * allocator high-water marks. Child pools overlap parents; never sum them.
 * Invalid/in-progress samples are reported without stopping or changing CPU
 * state. mmu_translate(..., nullptr, &status) cannot call a guest fault handler.
 */
struct pnsi_heap_pool {
    uint32_t address, previous, next, base, size, available;
    unsigned char name[8];
};
struct pnsi_heap_history {
    bool used;
    pnsi_heap_pool pool;
    uint32_t minimum;
    uint64_t samples, first_guest_ns;
};
static pnsi_heap_history pnsi_heap_history_slots[16];
static bool pnsi_heap_clock_seen, pnsi_heap_clock_invalid;
static uint64_t pnsi_heap_last_ns;

static bool pnsi_heap_read(uint32_t address, void *destination, uint32_t bytes) {
    if (address < 0x10000000u || address >= 0x20000000u || bytes > 0x20000000u-address)
        return false;
    auto out = static_cast<unsigned char *>(destination);
    while (bytes) {
        const uint32_t n = std::min(bytes, 1024u-(address&1023u));
        uint8_t status = 0;
        const uint32_t pa = mmu_translate(address, false, nullptr, &status);
        if (status || pa < 0x10000000u || pa >= 0x12000000u || n > 0x12000000u-pa)
            return false;
        const void *p = phys_mem_ptr(pa, n);
        if (!p) return false;
        memcpy(out, p, n);
        address += n; out += n; bytes -= n;
    }
    return true;
}

static const char *pnsi_heap_snapshot(pnsi_heap_pool (&pools)[16], uint32_t &count) {
    uint32_t head = 0;
    if (!pnsi_heap_read(0x11486a5cu, &count, 4) || !pnsi_heap_read(0x11486a68u, &head, 4))
        return "globals-unreadable";
    if (!count || count > 16) return "pool-count-unavailable-or-exceeds-16";
    uint32_t address = head;
    for (uint32_t i = 0; i < count; ++i) {
        if (address & 3) return "unaligned-pool";
        for (uint32_t j = 0; j < i; ++j)
            if (pools[j].address == address) return "early-list-cycle";
        uint32_t words[17] = {};
        if (!pnsi_heap_read(address, words, sizeof words)) return "pool-unreadable";
        if (words[5] != 0x44594e41u) return "pool-magic";
        const uint32_t base = words[8], size = words[9], available = words[11];
        if (!size || base < 0x10000000u || base >= 0x12000000u || size > 0x12000000u-base)
            return "pool-extent-outside-cm-ram";
        if (available > size) return "available-exceeds-size";
        pools[i] = {address, words[0], words[1], base, size, available, {}};
        memcpy(pools[i].name, words+6, 8);
        address = words[1];
    }
    if (address != head) return "list-does-not-close";
    for (uint32_t i = 0; i < count; ++i)
        if (pools[i].previous != pools[(i+count-1)%count].address) return "reverse-link-mismatch";
    uint32_t after_count = 0, after_head = 0;
    if (!pnsi_heap_read(0x11486a5cu, &after_count, 4) || !pnsi_heap_read(0x11486a68u, &after_head, 4) ||
        after_count != count || after_head != head) return "pool-list-changed";
    return nullptr;
}

static void pnsi_heap_bad_sample(uint64_t guest_ns, const char *reason) {
    if (trace_file) fprintf(trace_file,
        "{\"kind\":\"si2-heap-sample\",\"guest_ns\":%" PRIu64 ",\"valid\":false,"
        "\"reason\":\"%s\",\"period_ns\":1000000000,\"true_heap_peak\":false}\n", guest_ns, reason);
}

static void pnsi_heap_name(const unsigned char (&name)[8]) {
    fputc('"', trace_file);
    for (unsigned i = 0; i < 8 && name[i]; ++i) {
        if (name[i] >= 32 && name[i] < 127 && name[i] != '"' && name[i] != '\\') fputc(name[i], trace_file);
        else fprintf(trace_file, "\\u%04x", unsigned(name[i]));
    }
    fputc('"', trace_file);
}

static void pnsi_observe_heap(uint64_t guest_ns) {
    if (pnsi_heap_clock_invalid) return;
    if (pnsi_heap_clock_seen) {
        if (guest_ns < pnsi_heap_last_ns) {
            pnsi_heap_clock_invalid = true;
            pnsi_heap_bad_sample(guest_ns, "guest-time-regressed");
            return;
        }
        if (guest_ns-pnsi_heap_last_ns < 1000000000u) return;
    }
    pnsi_heap_clock_seen = true;
    pnsi_heap_last_ns = guest_ns;
    pnsi_heap_pool pools[16] = {};
    uint32_t count = 0;
    const char *error = pnsi_heap_snapshot(pools, count);
    if (error) { pnsi_heap_bad_sample(guest_ns, error); return; }
    /* Commit host minima only after every record and history slot validates.
     * Reusing a pool address for a new name/base/size starts a new minimum.
     * More than 16 distinct addresses during this process is explicit unknown.
     */
    pnsi_heap_history next[16];
    memcpy(next, pnsi_heap_history_slots, sizeof next);
    unsigned indexes[16] = {};
    for (uint32_t i = 0; i < count; ++i) {
        unsigned slot = 16, empty = 16;
        for (unsigned j = 0; j < 16; ++j) {
            if (next[j].used && next[j].pool.address == pools[i].address) slot = j;
            if (!next[j].used && empty == 16) empty = j;
        }
        if (slot == 16) slot = empty;
        if (slot == 16) { pnsi_heap_bad_sample(guest_ns, "history-exceeds-16-identities"); return; }
        const bool same = next[slot].used && next[slot].pool.base == pools[i].base &&
            next[slot].pool.size == pools[i].size && !memcmp(next[slot].pool.name, pools[i].name, 8);
        if (!same) next[slot] = {true, pools[i], pools[i].available, 0, guest_ns};
        next[slot].pool = pools[i];
        next[slot].minimum = std::min(next[slot].minimum, pools[i].available);
        if (next[slot].samples != UINT64_MAX) ++next[slot].samples;
        indexes[i] = slot;
    }
    memcpy(pnsi_heap_history_slots, next, sizeof next);
    if (!trace_file) return;
    fprintf(trace_file,
        "{\"kind\":\"si2-heap-sample\",\"guest_ns\":%" PRIu64 ",\"valid\":true,\"period_ns\":1000000000,"
        "\"minimum_scope\":\"valid samples in this host observer process\",\"true_heap_peak\":false,"
        "\"pool_totals_additive\":false,\"count\":%u,\"pools\":[", guest_ns, count);
    for (uint32_t i = 0; i < count; ++i) {
        const auto &h = pnsi_heap_history_slots[indexes[i]];
        fprintf(trace_file, "%s{\"address\":%u,\"name\":", i ? "," : "", h.pool.address);
        pnsi_heap_name(h.pool.name);
        fprintf(trace_file,
            ",\"base\":%u,\"size\":%u,\"available\":%u,\"sampled_minimum_available\":%u,"
            "\"valid_samples\":%" PRIu64 ",\"identity_first_guest_ns\":%" PRIu64 "}",
            h.pool.base, h.pool.size, h.pool.available, h.minimum, h.samples, h.first_guest_ns);
    }
    fputs("]}\n", trace_file);
}
