/* SPDX-License-Identifier: MIT */
#include "pnsc_transaction.h"

/* Wire encoding is explicitly little endian; no native structure is stored. */
#define HEADER_CRC_AT 52u
#define RECORD_CRC_AT 64u
#define RECORD_VERSION 1u
#define OP_INITIAL 0u
#define OP_WRITE 1u

static const uint8_t header_magic[8] = {'P','N','S','T','X','0','3',0};
static const uint8_t record_magic[8] = {'P','N','S','T','J','R','0','3'};
struct record {
    uint32_t generation, slot, op, lba, count, crc;
    uint64_t txid;
};

/* These helpers retain byte-buffer semantics. Only aligned words wholly
 * inside the declared range use word accesses; different source/destination
 * alignments and all tails keep the byte path. may_alias permits the native
 * compiler to copy arbitrary wire bytes without strict-aliasing assumptions.
 * No buffer, persistent format, transaction ordering or I/O barrier changes. */
typedef uint32_t buffer_word __attribute__((__may_alias__));
static void zero(void *p, uint32_t n) {
    uint8_t *b = p;
    while (n && ((uintptr_t)b & 3u)) { *b++ = 0; --n; }
    while (n >= 4u) { *(buffer_word *)b = 0; b += 4; n -= 4; }
    while (n--) *b++ = 0;
}
static void copy(void *to, const void *from, uint32_t n) {
    uint8_t *d = to; const uint8_t *s = from;
    if (!(((uintptr_t)d ^ (uintptr_t)s) & 3u)) {
        while (n && ((uintptr_t)d & 3u)) { *d++ = *s++; --n; }
        while (n >= 4u) {
            *(buffer_word *)d = *(const buffer_word *)s;
            d += 4; s += 4; n -= 4;
        }
    }
    while (n--) *d++ = *s++;
}
static int equal(const void *a, const void *b, uint32_t n) {
    const uint8_t *x = a, *y = b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}
static int is_zero(const uint8_t *p, uint32_t n) {
    while (n && ((uintptr_t)p & 3u)) { if (*p++) return 0; --n; }
    while (n >= 4u) {
        if (*(const buffer_word *)p) return 0;
        p += 4; n -= 4;
    }
    while (n--) if (*p++) return 0;
    return 1;
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)x; p[1] = (uint8_t)(x >> 8);
    p[2] = (uint8_t)(x >> 16); p[3] = (uint8_t)(x >> 24);
}
static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p) | (uint64_t)get32(p + 4) << 32;
}
static void put64(uint8_t *p, uint64_t x) {
    put32(p, (uint32_t)x); put32(p + 4, (uint32_t)(x >> 32));
}
static uint32_t crc_update(uint32_t crc, const void *data, uint32_t n) {
    /* Four reflected 0xedb88320 steps per lookup. A 64-byte constant table
     * stays in the existing resident code pages; no additional RAM or state. */
    static const uint32_t step[16] = {
        0x00000000u,0x1db71064u,0x3b6e20c8u,0x26d930acu,
        0x76dc4190u,0x6b6b51f4u,0x4db26158u,0x5005713cu,
        0xedb88320u,0xf00f9344u,0xd6d6a3e8u,0xcb61b38cu,
        0x9b64c2b0u,0x86d3d2d4u,0xa00ae278u,0xbdbdf21cu
    };
    const uint8_t *p = data;
    while (n--) {
        crc ^= *p++;
        crc = (crc >> 4) ^ step[crc & 15u];
        crc = (crc >> 4) ^ step[crc & 15u];
    }
    return crc;
}
/* Header and descriptor sectors both end in reserved zero bytes. Encoding
 * owns and zeroes the whole sector; decoding checks every reserved byte before
 * calling here. Advance that known-zero suffix algebraically, preserving the
 * exact on-disk CRC (including the zeroed CRC field), without rereading it.
 * Each column is CRC(1 << bit) advanced by 1984 zero bytes, no final XOR.
 * Generated with 8 * 1984 reflected steps using polynomial 0xedb88320. */
static uint32_t block_crc(const uint8_t *p, uint32_t at) {
    static const uint32_t zero_suffix[32] = {
        0x0b7b8ffbu,0x16f71ff6u,0x2dee3fecu,0x5bdc7fd8u,
        0xb7b8ffb0u,0xb400f921u,0xb370f403u,0xbd90ee47u,
        0xa050dacfu,0x9bd0b3dfu,0xecd061ffu,0x02d1c5bfu,
        0x05a38b7eu,0x0b4716fcu,0x168e2df8u,0x2d1c5bf0u,
        0x5a38b7e0u,0xb4716fc0u,0xb393d9c1u,0xbc56b5c3u,
        0xa3dc6dc7u,0x9cc9ddcfu,0xe2e2bddfu,0x1eb47dffu,
        0x3d68fbfeu,0x7ad1f7fcu,0xf5a3eff8u,0x3036d9b1u,
        0x606db362u,0xc0db66c4u,0x5ac7cbc9u,0xb58f9792u,
    };
    static const uint8_t zeros[12] = {0};
    _Static_assert(PNST_SECTOR_BYTES == 2048u && HEADER_CRC_AT == 52u &&
                   RECORD_CRC_AT == 64u, "fixed metadata CRC suffix");
    uint32_t crc = crc_update(0xffffffffu, p, at), result = 0;
    crc = crc_update(crc, zeros, RECORD_CRC_AT - at);
    for (uint32_t i = 0; i < 32u; ++i, crc >>= 1)
        if (crc & 1u) result ^= zero_suffix[i];
    return result ^ 0xffffffffu;
}
static uint32_t descriptor_offset(uint32_t slot) {
    return PNST_SECTOR_BYTES + slot * PNST_SLOT_BYTES;
}
static uint32_t payload_offset(uint32_t slot) {
    return descriptor_offset(slot) + PNST_SECTOR_BYTES;
}
uint32_t pnst_required_bytes(uint32_t sectors) {
    if (!sectors || sectors > PNST_MAX_SECTORS) return 0;
    return PNST_DATA_OFFSET + sectors * PNST_SECTOR_BYTES;
}
uint32_t pnst_context_bytes(void) { return (uint32_t)sizeof(struct pnst_context); }

static int32_t fault(struct pnst_context *c, int32_t result) {
    c->state = PNST_FAULT; c->busy = 0;
    return result;
}
static int valid_io(const struct pnst_io *io) {
    return io && io->read_at && io->write_at && io->sync && io->size;
}
static void initialize(struct pnst_context *c, const struct pnst_io *io, void *owner) {
    zero(c, (uint32_t)sizeof(*c)); c->io = io; c->owner = owner;
    c->state = PNST_FAULT; c->busy = 1;
}
static int external_buffer(const struct pnst_context *c, const void *data, uint32_t bytes) {
    uintptr_t lo = (uintptr_t)data, base = (uintptr_t)c;
    if (!data || lo > UINTPTR_MAX - bytes) return 0;
    return lo + bytes <= base || lo >= base + sizeof(*c);
}
static int range(const struct pnst_context *c, uint32_t lba, uint32_t count) {
    return count && count <= PNST_MAX_SECTORS_PER_WRITE &&
           lba < c->sectors && count <= c->sectors - lba;
}
static void encode_header(struct pnst_context *c) {
    uint8_t *p = c->scratch;
    zero(p, PNST_SECTOR_BYTES); copy(p, header_magic, 8);
    put32(p + 8, PNST_FORMAT_VERSION); put32(p + 12, PNST_SECTOR_BYTES);
    put32(p + 16, PNST_SECTOR_BYTES); put32(p + 20, c->sectors);
    put32(p + 24, PNST_MAX_SECTORS_PER_WRITE); put32(p + 28, PNST_DATA_OFFSET);
    copy(p + 32, c->uuid, 16); put32(p + 48, 1); /* required strong-sync protocol */
    put32(p + HEADER_CRC_AT, block_crc(p, HEADER_CRC_AT));
}
static void encode_record(struct pnst_context *c, const struct record *r) {
    uint8_t *p = c->scratch;
    zero(p, PNST_SECTOR_BYTES); copy(p, record_magic, 8);
    put32(p + 8, RECORD_VERSION); put32(p + 12, PNST_SECTOR_BYTES);
    put32(p + 16, r->generation); put32(p + 20, r->op);
    put64(p + 24, r->txid); put32(p + 32, r->lba); put32(p + 36, r->count);
    put32(p + 40, r->count * PNST_SECTOR_BYTES); put32(p + 44, r->crc);
    copy(p + 48, c->uuid, 16);
    put32(p + RECORD_CRC_AT, block_crc(p, RECORD_CRC_AT));
}
static int decode_record(struct pnst_context *c, uint32_t slot, struct record *r) {
    uint8_t *p = c->scratch;
    if (!equal(p, record_magic, 8) || get32(p + 8) != RECORD_VERSION ||
        get32(p + 12) != PNST_SECTOR_BYTES ||
        !equal(p + 48, c->uuid, 16) ||
        !is_zero(p + 68, PNST_SECTOR_BYTES - 68) ||
        get32(p + RECORD_CRC_AT) != block_crc(p, RECORD_CRC_AT)) return 0;
    r->generation = get32(p + 16); r->op = get32(p + 20);
    r->txid = get64(p + 24); r->lba = get32(p + 32);
    r->count = get32(p + 36); r->crc = get32(p + 44); r->slot = slot;
    if ((r->generation & 1u) != slot ||
        get32(p + 40) != r->count * PNST_SECTOR_BYTES) return 0;
    if (r->op == OP_INITIAL)
        return !slot && !r->generation && !r->txid && !r->lba && !r->count && !r->crc;
    return r->op == OP_WRITE && r->generation && r->txid && range(c, r->lba, r->count);
}
static void remember(struct pnst_context *c, const struct record *r) {
    c->generation = r->generation; c->slot = r->slot; c->last_txid = r->txid;
    c->last_lba = r->lba; c->last_count = r->count; c->last_crc = r->crc;
}

/* Validate the newest committed payload before touching logical data. A valid
 * descriptor with an invalid payload is corruption: NEVER fall back to the
 * older slot. The older slot's payload may legitimately have been overwritten
 * by an uncommitted next transaction, so it is intentionally not validated.
 */
static int32_t validate_payload(struct pnst_context *c, const struct record *r) {
    uint32_t crc = 0xffffffffu;
    if (r->op == OP_INITIAL) return PNST_OK;
    for (uint32_t i = 0; i < r->count; ++i) {
        if (c->io->read_at(c->owner, payload_offset(r->slot) + i * PNST_SECTOR_BYTES,
                           c->scratch, PNST_SECTOR_BYTES)) return PNST_IO;
        crc = crc_update(crc, c->scratch, PNST_SECTOR_BYTES);
    }
    return (crc ^ 0xffffffffu) == r->crc ? PNST_OK : PNST_CORRUPT;
}
static int32_t apply_payload(struct pnst_context *c, const struct record *r) {
    int32_t result = validate_payload(c, r);
    if (result || r->op == OP_INITIAL) return result;
    /* For a single sector scratch is exactly the verified payload. Do not
     * replace it with an unchecked re-read. No callback runs in between. */
    if (r->count == 1u)
        return c->io->write_at(c->owner, PNST_DATA_OFFSET + r->lba * PNST_SECTOR_BYTES,
                               c->scratch, PNST_SECTOR_BYTES) ? PNST_IO : PNST_OK;
    for (uint32_t i = 0; i < r->count; ++i) {
        if (c->io->read_at(c->owner, payload_offset(r->slot) + i * PNST_SECTOR_BYTES,
                           c->scratch, PNST_SECTOR_BYTES) ||
            c->io->write_at(c->owner, PNST_DATA_OFFSET + (r->lba + i) * PNST_SECTOR_BYTES,
                            c->scratch, PNST_SECTOR_BYTES)) return PNST_IO;
    }
    return PNST_OK;
}
static int32_t replay(struct pnst_context *c, const struct record *r) {
    int32_t result = apply_payload(c, r);
    if (result || r->op == OP_INITIAL) return result;
    return c->io->sync(c->owner) ? PNST_IO : PNST_OK;
}
static struct record pending_record(const struct pnst_context *c) {
    struct record r;
    r.generation=c->generation; r.slot=c->slot; r.op=OP_WRITE;
    r.lba=c->last_lba; r.count=c->last_count; r.crc=c->last_crc;
    r.txid=c->last_txid;
    return r;
}

int32_t pnst_format(struct pnst_context *c, const struct pnst_io *io, void *owner,
                    const uint8_t uuid[16], uint32_t sectors) {
    uint32_t size, bytes = pnst_required_bytes(sectors); uint8_t saved_uuid[16];
    struct record initial;
    if (!c || !valid_io(io) || !io->resize || !uuid || is_zero(uuid, 16))
        return PNST_INVALID;
    if (!bytes) return PNST_CAPACITY;
    zero(&initial, (uint32_t)sizeof(initial));
    copy(saved_uuid, uuid, 16);
    initialize(c, io, owner); copy(c->uuid, saved_uuid, 16);
    c->sectors = sectors; c->file_bytes = bytes;
    if (io->size(owner, &size)) return fault(c, PNST_IO);
    if (size) return fault(c, PNST_STATE);
    if (io->resize(owner, bytes) || io->size(owner, &size)) return fault(c, PNST_IO);
    if (size != bytes) return fault(c, PNST_CAPACITY);
    zero(c->scratch, PNST_SECTOR_BYTES);
    for (uint32_t offset = 0; offset < bytes; offset += PNST_SECTOR_BYTES)
        if (io->write_at(owner, offset, c->scratch, PNST_SECTOR_BYTES))
            return fault(c, PNST_IO);
    if (io->sync(owner)) return fault(c, PNST_IO);
    encode_record(c, &initial);
    if (io->write_at(owner, descriptor_offset(0), c->scratch, PNST_SECTOR_BYTES) ||
        io->sync(owner)) return fault(c, PNST_IO);
    encode_header(c);
    if (io->write_at(owner, 0, c->scratch, PNST_SECTOR_BYTES) || io->sync(owner))
        return fault(c, PNST_IO);
    remember(c, &initial); c->busy = 0; c->state = PNST_READY;
    return PNST_OK;
}

int32_t pnst_validate_header(const void *header, uint32_t header_bytes,
                             uint32_t file_bytes, const uint8_t expected_uuid[16],
                             uint32_t expected_sectors, struct pnst_identity *identity) {
    const uint8_t *p = header;
    uint32_t sectors, required;
    uintptr_t in = (uintptr_t)header, out = (uintptr_t)identity;
    if (!p || !identity || header_bytes != PNST_SECTOR_BYTES ||
        in > UINTPTR_MAX - header_bytes || out > UINTPTR_MAX - sizeof(*identity) ||
        !(out + sizeof(*identity) <= in || out >= in + header_bytes)) return PNST_INVALID;
    if (file_bytes < PNST_DATA_OFFSET + PNST_SECTOR_BYTES || file_bytes > 0x7fffffffu)
        return PNST_CAPACITY;
    if (!equal(p, header_magic, 8) || get32(p + 8) != PNST_FORMAT_VERSION ||
        get32(p + 12) != PNST_SECTOR_BYTES || get32(p + 16) != PNST_SECTOR_BYTES ||
        get32(p + 24) != PNST_MAX_SECTORS_PER_WRITE || get32(p + 28) != PNST_DATA_OFFSET ||
        get32(p + 48) != 1 || !is_zero(p + 56, PNST_SECTOR_BYTES - 56) ||
        get32(p + HEADER_CRC_AT) != block_crc(p, HEADER_CRC_AT) || is_zero(p + 32, 16))
        return PNST_CORRUPT;
    sectors = get32(p + 20); required = pnst_required_bytes(sectors);
    if (!required || required != file_bytes) return PNST_CAPACITY;
    if ((expected_uuid && !equal(expected_uuid, p + 32, 16)) ||
        (expected_sectors && expected_sectors != sectors)) return PNST_IDENTITY;
    copy(identity->uuid, p + 32, 16);
    identity->sectors = sectors; identity->file_bytes = file_bytes;
    return PNST_OK;
}

static int32_t open_policy(struct pnst_context *c, const struct pnst_io *io, void *owner,
                  const uint8_t expected_uuid[16], uint32_t expected_sectors, int strict) {
    uint32_t size; struct record records[2], *latest;
    int good[2]; int32_t result; uint8_t *p, saved_uuid[16];
    struct pnst_identity identity;
    if (!c || !valid_io(io)) return PNST_INVALID;
    if (expected_uuid) copy(saved_uuid, expected_uuid, 16);
    initialize(c, io, owner); p = c->scratch;
    if (io->size(owner, &size)) return fault(c, PNST_IO);
    if (size < PNST_DATA_OFFSET + PNST_SECTOR_BYTES || size > 0x7fffffffu)
        return fault(c, PNST_CAPACITY);
    if (io->read_at(owner, 0, p, PNST_SECTOR_BYTES)) return fault(c, PNST_IO);
    result = pnst_validate_header(p, PNST_SECTOR_BYTES, size,
                                  expected_uuid ? saved_uuid : NULL,
                                  expected_sectors, &identity);
    if (result) return fault(c, result);
    c->sectors = identity.sectors; c->file_bytes = identity.file_bytes;
    copy(c->uuid, identity.uuid, 16);
    for (uint32_t slot = 0; slot < 2; ++slot) {
        if (io->read_at(owner, descriptor_offset(slot), p, PNST_SECTOR_BYTES))
            return fault(c, PNST_IO);
        good[slot] = decode_record(c, slot, &records[slot]);
    }
    /* With protocol 1 a damaged descriptor cannot be distinguished from a
     * torn unacknowledged replacement. Selecting the other slot can overwrite
     * an acknowledged transaction. The strict policy stops BEFORE replay or
     * any write; it does not invent a missing generation or repair the file. */
    if (strict && (!good[0] || !good[1])) return fault(c, PNST_CORRUPT);
    if (!good[0] && !good[1]) return fault(c, PNST_CORRUPT);
    latest = good[0] ? &records[0] : &records[1];
    if (good[0] && good[1]) {
        if (records[1].generation > records[0].generation) latest = &records[1];
        struct record *older = &records[latest->slot ^ 1u];
        if (latest->generation - older->generation != 1u || latest->txid <= older->txid)
            return fault(c, PNST_CORRUPT);
    }
    result = replay(c, latest);
    if (result) return fault(c, result);
    remember(c, latest); c->state = PNST_READY; c->busy = 0;
    return PNST_OK;
}

int32_t pnst_open(struct pnst_context *c, const struct pnst_io *io, void *owner,
                  const uint8_t expected_uuid[16], uint32_t expected_sectors) {
    return open_policy(c, io, owner, expected_uuid, expected_sectors, 0);
}
int32_t pnst_open_strict(struct pnst_context *c, const struct pnst_io *io, void *owner,
                  const uint8_t expected_uuid[16], uint32_t expected_sectors) {
    return open_policy(c, io, owner, expected_uuid, expected_sectors, 1);
}

int32_t pnst_format_strict(struct pnst_context *c, const struct pnst_io *io, void *owner,
                    const uint8_t uuid[16], uint32_t sectors) {
    uint8_t initial_sector[PNST_SECTOR_BYTES];
    int32_t result = pnst_format(c, io, owner, uuid, sectors);
    if (result) return result;
    /* A normal second, adjacent generation primes the unused slot. There is
     * no new wire protocol, duplicate descriptor or external generation file.
     * The newly formatted logical sector is already zero. If interrupted,
     * creation has not succeeded and strict open may reject the partial file. */
    zero(initial_sector, sizeof(initial_sector));
    return pnst_write(c, 1, 0, initial_sector, 1);
}

int32_t pnst_read(struct pnst_context *c, uint32_t lba, void *data, uint32_t count) {
    if (!c || c->state != PNST_READY || c->busy) return PNST_STATE;
    if (!range(c, lba, count) || !external_buffer(c, data, count * PNST_SECTOR_BYTES))
        return PNST_INVALID;
    c->busy = 1;
    if (c->pending_home && lba < c->last_lba + c->last_count &&
        c->last_lba < lba + count) {
        struct record r=pending_record(c);
        int32_t result=validate_payload(c,&r);
        if (result) return fault(c,result);
        /* At most four sectors; compose home/journal/home without another
         * cache, without publishing stale data, and without a write. */
        for (uint32_t i=0;i<count;++i) {
            uint32_t sector=lba+i;
            uint32_t offset=PNST_DATA_OFFSET+sector*PNST_SECTOR_BYTES;
            if (sector>=r.lba && sector-r.lba<r.count)
                offset=payload_offset(r.slot)+(sector-r.lba)*PNST_SECTOR_BYTES;
            if (c->io->read_at(c->owner,offset,(uint8_t *)data+i*PNST_SECTOR_BYTES,
                              PNST_SECTOR_BYTES)) return fault(c,PNST_IO);
        }
        c->busy=0; return PNST_OK;
    }
    if (c->io->read_at(c->owner, PNST_DATA_OFFSET + lba * PNST_SECTOR_BYTES,
                       data, count * PNST_SECTOR_BYTES)) return fault(c, PNST_IO);
    c->busy = 0; return PNST_OK;
}

static int32_t write_policy(struct pnst_context *c, uint64_t txid, uint32_t lba,
                           const void *data, uint32_t count, int journaled) {
    const uint8_t *bytes = data; uint32_t crc; int32_t result;
    struct record r;
    if (!c || c->state != PNST_READY || c->busy) return PNST_STATE;
    if (!txid || !range(c, lba, count) ||
        !external_buffer(c, data, count * PNST_SECTOR_BYTES)) return PNST_INVALID;
    if (txid < c->last_txid) return PNST_STALE_TXID;
    crc = crc_update(0xffffffffu, data, count * PNST_SECTOR_BYTES) ^ 0xffffffffu;
    if (txid == c->last_txid) {
        uint32_t stored_crc = 0xffffffffu; int identical = 1;
        if (lba != c->last_lba || count != c->last_count || crc != c->last_crc)
            return PNST_CONFLICT;
        c->busy = 1;
        for (uint32_t i = 0; i < count; ++i) {
            if (c->io->read_at(c->owner, payload_offset(c->slot) + i * PNST_SECTOR_BYTES,
                               c->scratch, PNST_SECTOR_BYTES)) return fault(c, PNST_IO);
            stored_crc = crc_update(stored_crc, c->scratch, PNST_SECTOR_BYTES);
            if (!equal(c->scratch, bytes + i * PNST_SECTOR_BYTES, PNST_SECTOR_BYTES))
                identical = 0;
        }
        if ((stored_crc ^ 0xffffffffu) != c->last_crc) return fault(c, PNST_CORRUPT);
        c->busy = 0;
        if (!identical) return PNST_CONFLICT;
        if (!journaled && c->pending_home) {
            result=pnst_sync(c);
            if (result) return result;
        }
        return PNST_ALREADY_COMMITTED;
    }
    if (c->generation == 0xffffffffu) return PNST_CAPACITY;
    /* A valid caller returning to the eager policy gets original home
     * durability. Invalid/conflicting requests above never trigger writes. */
    if (!journaled && c->pending_home) {
        result=pnst_sync(c);
        if (result) return result;
    }
    c->busy = 1;
    r.generation = c->generation + 1u; r.slot = c->slot ^ 1u; r.op = OP_WRITE;
    r.txid = txid; r.lba = lba; r.count = count; r.crc = crc;
    if (c->pending_home) {
        struct record previous=pending_record(c);
        result=apply_payload(c,&previous);
        if (result) return fault(c,result);
    }
    if (c->io->write_at(c->owner, payload_offset(r.slot), data, count * PNST_SECTOR_BYTES) ||
        c->io->sync(c->owner)) return fault(c, PNST_IO);
    c->pending_home=0;
    if (journaled) {
        /* Read and verify the durable payload before publishing its descriptor.
         * No acknowledgement relies on a volatile caller buffer. */
        result=validate_payload(c,&r);
        if (result) return fault(c,result);
    }
    encode_record(c, &r);
    if (c->io->write_at(c->owner, descriptor_offset(r.slot), c->scratch, PNST_SECTOR_BYTES) ||
        c->io->sync(c->owner)) return fault(c, PNST_IO);
    if (journaled) c->pending_home=1;
    else {
        result = replay(c, &r);
        if (result) return fault(c, result);
    }
    remember(c, &r); c->busy = 0;
    return PNST_OK;
}
int32_t pnst_write(struct pnst_context *c, uint64_t txid, uint32_t lba,
                   const void *data, uint32_t count) {
    return write_policy(c,txid,lba,data,count,0);
}
int32_t pnst_write_journaled(struct pnst_context *c, uint64_t txid, uint32_t lba,
                            const void *data, uint32_t count) {
    return write_policy(c,txid,lba,data,count,1);
}

int32_t pnst_sync(struct pnst_context *c) {
    if (!c || c->state != PNST_READY || c->busy) return PNST_STATE;
    c->busy = 1;
    if (c->pending_home) {
        struct record r=pending_record(c);
        int32_t result=apply_payload(c,&r);
        if (result) return fault(c,result);
    }
    if (c->io->sync(c->owner)) return fault(c, PNST_IO);
    c->pending_home=0;
    c->busy = 0; return PNST_OK;
}
int32_t pnst_close(struct pnst_context *c) {
    int32_t result = pnst_sync(c);
    if (!result) c->state = PNST_CLOSED;
    return result;
}
