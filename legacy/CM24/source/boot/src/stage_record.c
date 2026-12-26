/* SPDX-License-Identifier: MIT
 * Only the exact approved 64-byte Fastboot diagnostic slot is writable.
 * No allocation, mutable globals, firmware-prefix writes or clock changes.
 */
#include "pn_stage_record.h"
#ifdef PN_CX_RETAINED
#include "pn_cx_stage.h"
#else
#include "pn_stage_build.h"
#endif

_Static_assert(sizeof(struct pn_stage_record) == PN_STAGE_BYTES, "stage ABI");
_Static_assert(PN_STAGE_RECORD_ADDRESS == 0x90030f00u, "only retained slot");

static void drain(void) {
    uint32_t zero = 0;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(zero) : "memory");
}
uint32_t pn_stage_crc32(const struct pn_stage_record *record) {
    const unsigned char *p = (const unsigned char *)record;
    uint32_t crc = ~0u;
    for (unsigned n = 0; n < 56; ++n) {
        crc ^= p[n];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0xedb88320u);
    }
    return ~crc;
}
int pn_stage_record_valid(const struct pn_stage_record *r) {
    return r->word[0] == PN_STAGE_MAGIC && r->word[1] == PN_STAGE_FORMAT &&
        r->word[2] && r->word[3] && r->word[6] >= PN_STAGE_PREPARED &&
        r->word[6] <= PN_STAGE_MAX &&
        r->word[15] == ((~r->word[14]) | 1u) &&
        pn_stage_crc32(r) == r->word[14];
}
int pn_stage_record_matches_build(const struct pn_stage_record *r) {
    return pn_stage_record_valid(r) && r->word[4] == PN_STAGE_BUILD_TAG0 &&
           r->word[5] == PN_STAGE_BUILD_TAG1;
}
void pn_stage_read(struct pn_stage_record *r) {
    const volatile uint32_t *slot = (const volatile uint32_t *)PN_STAGE_RECORD_ADDRESS;
    for (unsigned n = 0; n != PN_STAGE_WORDS; ++n) r->word[n] = slot[n];
}
static void sample(struct pn_stage_record *r) {
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(r->word[8]));
    r->word[9] = *(const volatile uint32_t *)0x900b0024u;
    r->word[10] = *(const volatile uint32_t *)0x900d0024u & 0xffffu;
    __asm__ volatile("mrs %0,cpsr" : "=r"(r->word[13]));
}
static void commit(struct pn_stage_record *r) {
    volatile uint32_t *slot = (volatile uint32_t *)PN_STAGE_RECORD_ADDRESS;
    r->word[14] = pn_stage_crc32(r);
    r->word[15] = (~r->word[14]) | 1u;
    slot[15] = 0;
    drain();
    for (unsigned n = 0; n != 15; ++n) slot[n] = r->word[n];
    drain();
    slot[15] = r->word[15];
    drain();
}
#ifdef PN_CX_RETAINED
void pn_stage_publish(struct pn_stage_record *r) {
    if (++r->word[3] == 0) r->word[3] = 1;
    commit(r);
}
#endif
int pn_stage_begin(void) {
    struct pn_stage_record old, r;
    pn_stage_read(&old);
    int known = pn_stage_record_valid(&old);
#ifdef PN_CX_RETAINED
    /* Fastboot belongs to the original OS. Never claim unknown contents,
     * even when the marker resembles ours but its checksum is damaged. */
    if (!known) {
        if (old.word[0] != 0 && old.word[0] != ~0u) return 0;
        for (unsigned i = 1; i < PN_STAGE_WORDS; i++)
            if (old.word[i] != old.word[0]) return 0;
    }
#endif
    uint32_t attempt = known ? old.word[2] + 1u : 1u;
    if (!attempt) attempt = 1;
    for (unsigned n = 0; n != PN_STAGE_WORDS; ++n) r.word[n] = 0;
    r.word[0] = PN_STAGE_MAGIC; r.word[1] = PN_STAGE_FORMAT;
    r.word[2] = attempt; r.word[3] = 1;
    r.word[4] = PN_STAGE_BUILD_TAG0; r.word[5] = PN_STAGE_BUILD_TAG1;
    r.word[6] = PN_STAGE_PREPARED;
    sample(&r); commit(&r); pn_stage_read(&old);
    for (unsigned n = 0; n != PN_STAGE_WORDS; ++n)
        if (r.word[n] != old.word[n]) return 0;
    return 1;
}
static void update(uint32_t stage, uint32_t error, uint32_t d0, uint32_t d1) {
    struct pn_stage_record r;
    pn_stage_read(&r);
    /* A damaged/uninitialized record is never used to steer boot behavior. */
    if (!pn_stage_record_matches_build(&r)) return;
    if (++r.word[3] == 0) r.word[3] = 1;
    if (stage) r.word[6] = stage;
    r.word[7] = error; r.word[11] = d0; r.word[12] = d1;
    sample(&r); commit(&r);
}
void pn_stage_note(uint32_t stage, uint32_t detail0, uint32_t detail1) {
    if (stage >= PN_STAGE_PREPARED && stage <= PN_STAGE_MAX)
        update(stage, 0, detail0, detail1);
}
void pn_stage_failure(uint32_t error, uint32_t detail0, uint32_t detail1) {
    if (error) update(0, error, detail0, detail1);
}
