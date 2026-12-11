#include "pnv_client.h"

static void zero(uint8_t *p, uint32_t n) { while (n--) *p++ = 0; }
static void copy(uint8_t *d, const uint8_t *s, uint32_t n) {
    while (n--) *d++ = *s++;
}
static int same(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t diff = 0;
    while (n--) diff |= *a++ ^ *b++;
    return diff == 0;
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
uint32_t pnv_crc32(const uint8_t *data, uint32_t bytes) {
    uint32_t c = 0xffffffffu;
    while (bytes--) {
        c ^= *data++;
        for (uint32_t i = 0; i < 8; ++i)
            c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
    }
    return ~c;
}
int pnv_init(pnv_client *c, pnv_transport transport, void *opaque,
             const uint8_t ticket[16], const uint8_t image_id[16], uint32_t sequence,
             uint32_t generation, uint32_t pages) {
    uint32_t any = 0, image_any = 0;
    if (!c) return PNV_INVALID;
    zero((uint8_t *)c, sizeof *c);
    c->closed = 1;
    if (!transport || !ticket || !image_id || !sequence || sequence > 0xfffffffeu ||
        !pages || pages > 65536u || (pages & 63u)) return PNV_INVALID;
    for (uint32_t i = 0; i < 16; ++i) { any |= ticket[i]; image_any |= image_id[i]; }
    if (!any || !image_any) return PNV_INVALID;
    c->transport = transport; c->opaque = opaque;
    copy(c->ticket, ticket, 16);
    copy(c->image_id, image_id, 16);
    c->sequence = sequence; c->generation = generation;
    c->pages = pages; c->closed = 0;
    return PNV_OK;
}

static int closed(pnv_client *c, int error) {
    if (c) c->closed = 1;
    return error;
}
static int exchange(pnv_client *c, uint32_t opcode, uint32_t page,
                    uint32_t column, const void *in, void *out,
                    uint32_t length) {
    uint32_t response_bytes = 0, request_bytes = 80, attempts, result, generation;
    if (!c || c->closed || !c->transport) return PNV_CLOSED;
    if (!c->sequence || c->sequence > 0xfffffffeu)
        return closed(c, PNV_PROTOCOL_FAILURE);
    if (opcode == PNV_READ || opcode == PNV_PROGRAM) {
        if (page >= c->pages || column > PNV_PAGE_BYTES || !length ||
            length > PNV_PAGE_BYTES - column ||
            (opcode == PNV_READ ? out == NULL : in == NULL)) return PNV_INVALID;
    } else if (opcode == PNV_ERASE) {
        if (page >= c->pages || (page & 63u)) return PNV_INVALID;
    } else if (opcode < PNV_SYNC || opcode > PNV_STATUS) return PNV_INVALID;
    zero(c->tx, 80);
    c->tx[0] = 'P'; c->tx[1] = 'N'; c->tx[2] = 'V'; c->tx[3] = '1';
    c->tx[4] = 1; c->tx[6] = (uint8_t)opcode;
    put32(c->tx + 8, c->sequence); put32(c->tx + 16, page);
    put32(c->tx + 20, column); put32(c->tx + 24, length);
    copy(c->tx + 32, c->ticket, 16);
    copy(c->tx + 64, c->image_id, 16);
    if (opcode == PNV_PROGRAM) {
        copy(c->tx + 80, in, length);
        request_bytes += length;
    }
    put32(c->tx + 48, pnv_crc32(c->tx + 80, request_bytes - 80));
    put32(c->tx + 52, pnv_crc32(c->tx, request_bytes));
    /* A lost ACK retries the exact same sequence and payload. No new command,
     * guessed success, physical fallback, or automatic erase is issued. */
    for (attempts = 0; attempts < 2; ++attempts) {
        response_bytes = 0;
        if (c->transport(c->opaque, c->tx, request_bytes, c->rx,
                         sizeof c->rx, &response_bytes) == 0) break;
    }
    if (attempts == 2) return closed(c, PNV_OFFLINE);
    if (response_bytes < 80 || response_bytes > sizeof c->rx)
        return closed(c, PNV_PROTOCOL_FAILURE);
    if (c->rx[0] != 'P' || c->rx[1] != 'N' || c->rx[2] != 'R' ||
        c->rx[3] != '1' || c->rx[4] != 1 || c->rx[5] != 0 ||
        c->rx[6] != opcode || c->rx[7] != 0 ||
        get32(c->rx + 8) != c->sequence || get32(c->rx + 16) != page ||
        get32(c->rx + 20) != column || get32(c->rx + 24) != length ||
        !same(c->rx + 32, c->ticket, 16) || !same(c->rx + 64, c->image_id, 16) || get32(c->rx + 56) ||
        get32(c->rx + 60)) return closed(c, PNV_PROTOCOL_FAILURE);
    {
        uint32_t crc = get32(c->rx + 52);
        put32(c->rx + 52, 0);
        if (pnv_crc32(c->rx, response_bytes) != crc ||
            pnv_crc32(c->rx + 80, response_bytes - 80) != get32(c->rx + 48))
            return closed(c, PNV_PROTOCOL_FAILURE);
    }
    result = get32(c->rx + 12); generation = get32(c->rx + 28);
    if (result > 1 || response_bytes != 80u +
        ((opcode == PNV_READ && result == 0) ? length : 0u))
        return closed(c, PNV_PROTOCOL_FAILURE);
    if (!result && (opcode == PNV_PROGRAM || opcode == PNV_ERASE)) {
        if (c->generation == 0xffffffffu || generation != c->generation + 1u)
            return closed(c, PNV_PROTOCOL_FAILURE);
    } else if (generation != c->generation)
        return closed(c, PNV_PROTOCOL_FAILURE);
    c->sequence += 1;
    c->generation = generation;
    if (result) return PNV_MEDIA_FAILURE;
    if (opcode == PNV_READ) copy(out, c->rx + 80, length);
    return PNV_OK;
}

int pnv_read(pnv_client *c, uint32_t p, uint32_t o, void *d, uint32_t n) {
    return exchange(c, PNV_READ, p, o, NULL, d, n);
}
int pnv_program(pnv_client *c, uint32_t p, uint32_t o, const void *d, uint32_t n) {
    return exchange(c, PNV_PROGRAM, p, o, d, NULL, n);
}
int pnv_erase(pnv_client *c, uint32_t page) {
    return exchange(c, PNV_ERASE, page, 0, NULL, NULL, 0);
}
int pnv_sync(pnv_client *c) { return exchange(c, PNV_SYNC, 0, 0, NULL, NULL, 0); }
int pnv_reset(pnv_client *c) { return exchange(c, PNV_RESET, 0, 0, NULL, NULL, 0); }
int pnv_status(pnv_client *c) { return exchange(c, PNV_STATUS, 0, 0, NULL, NULL, 0); }
