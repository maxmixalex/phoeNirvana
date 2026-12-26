/* SPDX-License-Identifier: MIT
 * WebUSB NAND backup. The PC opens a NavNet service. The application
 * transmits physical NAND pages, never files, and makes no NAND writes.
 */
#include "link.h"
#include "raw_read.h"

#define SERVICE 0x5d31u
#define MAXPKT 254u
#define TIMEOUT_MS 20000u
#define MAIN_BYTES 2048u
#ifdef PN_CM
#define check_reader cm_raw_check
#define read_page cm_raw_read
#define capture_page cm_raw_capture
#else
#define check_reader cx_raw_check
#define read_page cx_raw_read
#define capture_page cx_raw_capture
#endif

static void put16(uint8_t* p, uint32_t n) {
    p[0] = n;
    p[1] = n >> 8;
}
static void put32(uint8_t* p, uint32_t n) {
    put16(p, n);
    put16(p + 2, n >> 16);
}
static uint32_t get32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void tag(uint8_t* p, const char* s) {
    for (unsigned i = 0; i < 4; i++)
        p[i] = s[i];
}
static int has(const uint8_t* p, const char* s) {
    for (unsigned i = 0; i < 4; i++)
        if (p[i] != (uint8_t)s[i])
            return 0;
    return 1;
}
/* IEEE CRC32. Two nibble lookups per byte use only 64 bytes of constants. */
static uint32_t crc_add(uint32_t crc, const uint8_t* p, uint32_t n) {
    static const uint32_t table[] = {0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
                                     0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
                                     0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
                                     0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c};
    crc = ~crc;
    while (n--) {
        crc ^= *p++;
        crc = (crc >> 4) ^ table[crc & 15];
        crc = (crc >> 4) ^ table[crc & 15];
    }
    return ~crc;
}

static handle connect_pc(void) {
    handle op = nn_create();
    if (!op)
        return 0;
    handle ch = 0;
    if (nn_first(op) >= 0) {
        for (unsigned i = 0; i < 16; i++) {
            handle node = 0, candidate = 0;
            if (nn_next(op, &node) < 0 || !node)
                break;
            if (nn_open(node, SERVICE, &candidate) >= 0 && candidate) {
                ch = candidate;
                break;
            }
        }
        nn_end(op);
    }
    nn_destroy(op);
    return ch;
}

static int receive(handle ch, uint8_t* p, uint32_t n) {
    uint32_t got = 0;
    return nn_recv(ch, TIMEOUT_MS, p, n, &got) >= 0 && got == n;
}
static int fail(handle ch, uint32_t page, int reason) {
    uint8_t p[12];
    tag(p, "FAIL");
    put32(p + 4, page);
    put32(p + 8, (uint32_t)reason);
    nn_send(ch, p, sizeof(p));
    return 5;
}

static int stream(handle ch, uint32_t os_word, uint8_t* pages) {
    uint32_t max = link_max(ch);
    if (max > MAXPKT)
        max = MAXPKT;
    if (max < 32)
        return 4;
    int rc = check_reader();
    if (rc)
        return fail(ch, UINT32_MAX, rc);
    /* Cache the two initial pages for the transfer and bind a resumed file
     * to this same OS + manufacturing prefix. Never transmit the serial in
     * a separate field. Spare bytes are included only in the raw image. */
    uint32_t fingerprint = 0;
    for (unsigned i = 0; i < 2; i++) {
        uint8_t* p = pages + i * PAGE_BYTES;
        rc = read_page(i, p);
        if (rc)
            return fail(ch, i, rc);
        fingerprint = crc_add(fingerprint, p, MAIN_BYTES);
    }
    if (get32(pages) != 0x796eb03cu || get32(pages + PAGE_BYTES + 0x18) != 0x4c9e5f91u)
        return fail(ch, 0, -6);
    uint8_t p[MAXPKT];
    tag(p, "PN30");
    put32(p + 4, 2);
    put32(p + 8, 1);
    put32(p + 12, PAGE_COUNT);
    put32(p + 16, PAGE_BYTES);
    put32(p + 20, max);
    put32(p + 24, os_word);
    put32(p + 28, fingerprint);
    if (nn_send(ch, p, 32) < 0 || !receive(ch, p, 16))
        return 4;
    if (has(p, "STOP"))
        return 0;
    uint32_t start = get32(p + 4), count = get32(p + 8);
    if (!has(p, "READ") || get32(p + 12) != 1 || start >= PAGE_COUNT || !count ||
        count > PAGE_COUNT - start)
        return fail(ch, start, -7);
    for (uint32_t page = start; page < start + count; page++) {
        uint8_t* data = pages + (page & 1u) * PAGE_BYTES;
        /* Both identity pages have already left the sender by page 2.
         * Reuse the other slot only on a physical STATUS error. */
        int quality = 0;
        if (page >= 2) {
            quality = capture_page(page, data, pages + ((page & 1u) ^ 1u) * PAGE_BYTES);
            if (quality < 0 || quality > 2)
                return fail(ch, page, quality);
        }
        for (uint32_t off = 0; off < PAGE_BYTES;) {
            uint32_t n = PAGE_BYTES - off;
            if (n > max - 12)
                n = max - 12;
            tag(p, "DATA");
            put32(p + 4, page);
            put16(p + 8, off);
            put16(p + 10, n);
            for (uint32_t j = 0; j < n; j++)
                p[12 + j] = data[off + j];
            if (nn_send(ch, p, 12 + n) < 0)
                return 4;
            off += n;
        }
        uint32_t crc = crc_add(0, data, PAGE_BYTES);
        /* The CRC covers the actual controller bytes, including spare.
         * W30 receivers must stop instead of silently dropping warnings. */
        tag(p, quality == 1 ? "END1" : quality == 2 ? "END2" : "ENDP");
        put32(p + 4, page);
        put32(p + 8, crc);
        if (nn_send(ch, p, 12) < 0 || !receive(ch, p, 12))
            return 4;
        if (has(p, "STOP"))
            return 0;
        if (!has(p, "ACK!") || get32(p + 4) != page || get32(p + 8) != crc)
            return 4;
    }
    tag(p, "DONE");
    put32(p + 4, start);
    put32(p + 8, count);
    return nn_send(ch, p, 12) < 0 ? 4 : 0;
}

/* Before HELLO the receiver has no connection to report errors on. */
static int report(int status, const void* message) {
#ifndef PN_CM
    if (!available(14) || !available(30))
        return status;
#endif
    const char* options[] = {"DLG", 0};
    unsigned old = nd_interrupts(0);
    nd_dialog(0, u"NAND backup", message, options);
    nd_interrupts(old);
    return status;
}

__attribute__((section(".start"))) int main(int argc, char** argv) {
    (void)argc;
    (void)argv;
    uint32_t os_word = *(volatile const uint32_t*)(uintptr_t)0x10000020u;
    if (!link_available(os_word))
        return report(1, u"Required NavNet services unavailable. Check the target and Ndless.");
    void* owner = nd_malloc(2 * PAGE_BYTES + 31);
    if (!owner)
        return report(2, u"Not enough RAM. Close other applications first.");
    uint8_t* pages = (uint8_t*)(((uintptr_t)owner + 31u) & ~(uintptr_t)31u);
    /* Let the original USB stack dispatch and service its timeouts. */
    unsigned saved = nd_interrupts(0);
    int status = 3;
    handle ch = connect_pc();
    if (ch) {
        status = stream(ch, os_word, pages);
        nn_close(ch);
    }
    nd_interrupts(saved);
    nd_free(owner);
    if (status == 3)
        return report(3, u"Open the USB receiver on your computer and connect before starting.");
    return status;
}
