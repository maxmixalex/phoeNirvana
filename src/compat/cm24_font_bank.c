/* SPDX-License-Identifier: MIT */
#include "cm24_font_bank.h"

static int disjoint(const uint8_t *src, uint32_t sn, const uint8_t *dst, uint32_t dn) {
    uintptr_t s = (uintptr_t)src, d = (uintptr_t)dst;
    return s <= UINTPTR_MAX - sn && d <= UINTPTR_MAX - dn &&
        (s + sn <= d || d + dn <= s);
}

int pnfb_decode(const uint8_t *src, uint32_t src_bytes, uint8_t *dst,
                uint32_t dst_bytes) {
    uint32_t si = 0, di = 0;
    if (!src || !dst || !src_bytes || !dst_bytes ||
        dst_bytes > PNFB_MAX_BANK_BYTES ||
        src_bytes > PNFB_MAX_BANK_BYTES + PNFB_MAX_BANK_BYTES / 128u + 1u ||
        !disjoint(src, src_bytes, dst, dst_bytes))
        return PNFB_INVALID;
    while (si < src_bytes) {
        uint32_t token = src[si++], count;
        if (token & 128u) {
            count = (token & 127u) + 3u;
            if (si == src_bytes || count > dst_bytes - di) return PNFB_CORRUPT;
            uint8_t value = src[si++];
            while (count--) dst[di++] = value;
        } else {
            count = token + 1u;
            if (count > src_bytes - si || count > dst_bytes - di)
                return PNFB_CORRUPT;
            while (count--) dst[di++] = src[si++];
        }
    }
    return di == dst_bytes ? PNFB_OK : PNFB_CORRUPT;
}

int pnfb_decode_lz4(const uint8_t *src, uint32_t sn, uint8_t *dst, uint32_t dn) {
    uint32_t si = 0, di = 0;
    if (!src || !dst || !sn || !dn || dn > PNFB_MAX_BANK_BYTES ||
        sn > PNFB_MAX_BANK_BYTES + PNFB_MAX_BANK_BYTES / 255u + 16u ||
        !disjoint(src, sn, dst, dn)) return PNFB_INVALID;
    while (si < sn) {
        uint32_t token = src[si++], count = token >> 4;
        if (count == 15u) {
            uint32_t more;
            do {
                if (si == sn) return PNFB_CORRUPT;
                more = src[si++];
                if (count > dn || more > dn - count) return PNFB_CORRUPT;
                count += more;
            } while (more == 255u);
        }
        if (count > sn - si || count > dn - di) return PNFB_CORRUPT;
        while (count--) dst[di++] = src[si++];
        if (si == sn) return di == dn ? PNFB_OK : PNFB_CORRUPT;
        if (sn - si < 2u) return PNFB_CORRUPT;
        uint32_t offset = (uint32_t)src[si] | (uint32_t)src[si + 1u] << 8;
        si += 2u;
        if (!offset || offset > di) return PNFB_CORRUPT;
        count = (token & 15u) + 4u;
        if (count == 19u) {
            uint32_t more;
            do {
                if (si == sn) return PNFB_CORRUPT;
                more = src[si++];
                if (count > dn || more > dn - count) return PNFB_CORRUPT;
                count += more;
            } while (more == 255u);
        }
        if (count > dn - di) return PNFB_CORRUPT;
        /* Overlapping matches intentionally copy forwards byte-by-byte. */
        while (count--) { dst[di] = dst[di - offset]; ++di; }
    }
    /* A valid independent block ends with a literals-only sequence. */
    return PNFB_CORRUPT;
}

static uint32_t checksum(const uint8_t *p, uint32_t count) {
    uint32_t crc = 0xffffffffu;
    while (count--) {
        crc ^= *p++;
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static int acquire(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id,
                 const uint8_t *src, uint32_t src_bytes, uint32_t decoded_bytes,
                 uint32_t expected_crc32, const uint8_t **data,
                 int (*decode)(const uint8_t *, uint32_t, uint8_t *, uint32_t)) {
    if (!cache || !data) return PNFB_INVALID;
    *data = 0;
    if (!cache->data || !font_id || !decoded_bytes ||
        decoded_bytes > cache->capacity || decoded_bytes > PNFB_MAX_BANK_BYTES)
        return PNFB_INVALID;
    if (cache->valid && cache->font_id == font_id && cache->bank_id == bank_id &&
        cache->bytes == decoded_bytes && cache->crc32 == expected_crc32) {
        if (cache->borrows == 0xffffffffu) return PNFB_BUSY;
        ++cache->borrows;
        *data = cache->data;
        return PNFB_OK;
    }
    if (cache->borrows) return PNFB_BUSY;
    cache->valid = 0;
    int status = decode(src, src_bytes, cache->data, decoded_bytes);
    if (status != PNFB_OK) return status;
    if (checksum(cache->data, decoded_bytes) != expected_crc32) return PNFB_CORRUPT;
    cache->font_id = font_id;
    cache->bank_id = bank_id;
    cache->bytes = decoded_bytes;
    cache->crc32 = expected_crc32;
    cache->borrows = cache->valid = 1;
    *data = cache->data;
    return PNFB_OK;
}

int pnfb_acquire(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id,
                 const uint8_t *src, uint32_t src_bytes, uint32_t decoded_bytes,
                 uint32_t expected_crc32, const uint8_t **data) {
    return acquire(cache, font_id, bank_id, src, src_bytes, decoded_bytes,
                   expected_crc32, data, pnfb_decode);
}

int pnfb_acquire_lz4(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id,
                     const uint8_t *src, uint32_t src_bytes, uint32_t decoded_bytes,
                     uint32_t expected_crc32, const uint8_t **data) {
    return acquire(cache, font_id, bank_id, src, src_bytes, decoded_bytes,
                   expected_crc32, data, pnfb_decode_lz4);
}

int pnfb_release(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id) {
    if (!cache || !cache->valid || !cache->borrows || cache->font_id != font_id ||
        cache->bank_id != bank_id) return PNFB_INVALID;
    --cache->borrows;
    return PNFB_OK;
}
