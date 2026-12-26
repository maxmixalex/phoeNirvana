/* SPDX-License-Identifier: MIT
 * Reuse the CM24 transport and the legacy CX/CM Bootdata reader.
 * The sole client reads the current host record on its own device. No
 * alternate record, injected initial value, erase or program entry exists.
 */
#include <stdint.h>
#define R32(a) (*(volatile uint32_t*)(uintptr_t)(a))
#define DATA 0x81280000u
#define STATUS 0x81000380u
#define PAGE 2048u
#define SPARE 64u
#define BLOCK 0x20000u
#define ERROR (-1)
#define UNSUPPORTED (-6)
#define MAGIC 0x928cc6aau
extern int pn24_read_ready(void);
static uint32_t status(void) {
    R32(STATUS) = 0;
    __asm__ volatile("mcr p15, 0, %0, c7, c10, 4" ::"r"(0) : "memory");
    return R32(DATA);
}

static int pn_nand_read(uint32_t address, uint32_t column, uint8_t* out, uint32_t size) {
    if (address >= 0x400000 || (address & (PAGE - 1)) || column % 4 || column >= PAGE + SPARE ||
        !size || size > PAGE + SPARE - column || !out)
        return ERROR;
    if (!(status() & 0x40))
        return ERROR;
    R32(0x81918000u) = ((address >> 11) << 16) | column;
    if (pn24_read_ready())
        return ERROR;
    while (size) {
        uint32_t word = R32(DATA);
        for (unsigned lane = 0; lane < 4 && size; ++lane, --size) {
            *out++ = (uint8_t)word;
            word >>= 8;
        }
    }
    return (status() & 1) ? ERROR : 0;
}

static uint32_t parity8(uint32_t value) {
    value ^= value >> 4;
    value ^= value >> 2;
    value ^= value >> 1;
    return value & 1;
}
static uint32_t ecc(const uint8_t* data, uint32_t size, uint32_t axes) {
    /* Paired address parities, factored into byte address and bit address.
     * Boot partitions use one 512-byte code; legacy FlashFX uses two 256-byte
     * codes per sector. Neither depends on an emulated controller ECC result. */
    uint32_t rows = 0, columns = 0;
    for (uint32_t i = 0; i < size; i++) {
        uint32_t value = data[i];
        columns ^= value;
        if (parity8(value))
            rows ^= i;
    }
    uint32_t acc = (rows << 3) | parity8(columns & 0xaa) | (parity8(columns & 0xcc) << 1) |
                   (parity8(columns & 0xf0) << 2);
    uint32_t total = parity8(columns), code = 0xffffff;
    for (uint32_t axis = 0; axis < axes; axis++) {
        uint32_t high = (acc >> axis) & 1, low = high ^ total;
        code ^= low << (axis * 2);
        code ^= high << (axis * 2 + 1);
    }
    return code;
}
static uint32_t stored_ecc(const uint8_t* p) {
    uint32_t packed = p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16;
    return ((packed << 6) | (packed >> 18)) & 0xffffffu;
}
static int correct_ecc(uint8_t* data, const uint8_t* stored, uint32_t size, uint32_t axes) {
    uint32_t diff = ecc(data, size, axes) ^ stored_ecc(stored);
    if (!diff || (diff & (diff - 1)) == 0)
        return 0;
    uint32_t mask = (1u << (axes * 2)) - 1, paired = 0x555555u & mask;
    if ((diff & ~mask) || ((diff ^ (diff >> 1)) & paired) != paired)
        return ERROR;
    uint32_t bit = 0;
    for (uint32_t axis = 0; axis < axes; axis++)
        bit |= ((diff >> (axis * 2 + 1)) & 1) << axis;
    data[bit >> 3] ^= (uint8_t)(1u << (bit & 7));
    return 0;
}
static int marked(uint8_t value) {
    uint32_t diff = value ^ 0x0fu;
    return !diff || (diff & (diff - 1)) == 0;
}
static int check_ecc(uint8_t* page, const uint8_t* spare) {
    for (uint32_t sector = 0; sector < 4; sector++) {
        uint8_t* data = page + sector * 512;
        const uint8_t* oob = spare + sector * 16;
        if (marked(oob[7])) {
            if (correct_ecc(data, oob + 2, 256, 11) || correct_ecc(data + 256, oob + 8, 256, 11))
                return ERROR;
        } else if (correct_ecc(data, oob + 8, 512, 12))
            return ERROR;
    }
    return 0;
}
static int pn_nand_check_ecc(uint8_t* page) {
    return page ? check_ecc(page, page + PAGE) : ERROR;
}
/* Exported for observational snapshots; no host-visible control input. */
uint8_t pn_ptt_record[8];
uint32_t pn_ptt_last_page;
uint32_t pn_ptt_valid;

static uint32_t irq_save(void) {
    uint32_t old, masked;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(old), "=&r"(masked)::"memory", "cc");
    return old;
}
static void irq_restore(uint32_t old) {
    __asm__ volatile("msr cpsr_c,%0" ::"r"(old) : "memory", "cc");
}

static uint32_t u32(const uint8_t* p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static int read_page(uint32_t address, uint8_t* page) {
    return pn_nand_read(address, 0, page, PAGE + SPARE) || pn_nand_check_ecc(page) ? ERROR : 0;
}

static int load_record(void) {
    static uint8_t page[PAGE + SPARE]; /* Single owner under IRQ/FIQ mask. */
    uint8_t marker;
    if (read_page(PAGE, page) || u32(page + 0x18) != 0x4c9e5f91u)
        return ERROR;
    uint32_t first = u32(page + 0x34), end = u32(page + 0x2c), fs = u32(page + 0x38);
    if (fs != 0x400000u || first < BLOCK || first >= end || end > fs ||
        ((first | end) & (BLOCK - 1)) || end - first > 0x100000u)
        return ERROR;
    for (uint32_t block = end - BLOCK;; block -= BLOCK) {
        /* Samsung's first/second-page bad-block markers, as the NAND driver. */
        if (pn_nand_read(block, PAGE, &marker, 1))
            return ERROR;
        if (marker != 0xff)
            goto next_block;
        if (pn_nand_read(block + PAGE, PAGE, &marker, 1))
            return ERROR;
        if (marker != 0xff)
            goto next_block;
        if (read_page(block, page))
            return ERROR;
        if (u32(page) != MAGIC)
            goto next_block;
        for (uint32_t address = block; address < block + BLOCK; address += PAGE) {
            if (address != block && read_page(address, page))
                return ERROR;
            if (u32(page) != MAGIC)
                break;
            pn_ptt_last_page = address / PAGE;
        }
        /* The terminating page may be erased. Re-read the selected record
         * with ECC before exposing any bytes, including restrictions. */
        if (read_page(pn_ptt_last_page * PAGE, page))
            return ERROR;
        for (unsigned i = 0; i < 8; i++)
            pn_ptt_record[i] = page[8 + i];

        return 0;
    next_block:
        if (block == first)
            break;
    }
    return ERROR;
}

static int pn_ptt_refresh(void) {
    uint32_t old = irq_save();
    pn_ptt_valid = 0;
    int result = load_record();
    if (!result)
        pn_ptt_valid = 1;
    irq_restore(old);
    return result;
}

__attribute__((section(".entry"))) int pn_ptt_handler(void* handle, uint32_t* request) {
    (void)handle;
    if (!request)
        return ERROR;
    uint32_t op = request[0];
    request[2] = 0;
    request[3] = 0;
    if (op == 1 || op == 0x3ec) {
        int result = pn_ptt_refresh();
        request[2] = (uint32_t)result;
        return result;
    }
    if (op == 7 || op == 100 || op == 101)
        return 0;
    if (op == 0x3e9 || op == 0x3eb) {
        uint8_t* out = (uint8_t*)(uintptr_t)request[4];
        if (!out || (!pn_ptt_valid && pn_ptt_refresh())) {
            request[2] = (uint32_t)ERROR;
            return ERROR;
        }
        unsigned size = op == 0x3e9 ? 8u : 2u;
        for (unsigned i = 0; i < size; i++)
            out[i] = pn_ptt_record[i];
        return 0;
    }
    request[2] = (uint32_t)UNSUPPORTED;
    return UNSUPPORTED;
}
