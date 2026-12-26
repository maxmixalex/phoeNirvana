/* SPDX-License-Identifier: MIT
 * First-generation colour handhelds. Read only geometry, backlight and the
 * current display timings. Never copy a serial, certificate, document or ROM.
 */
#include <stdint.h>
/* The CPU maps these peripheral registers directly into the address space. */
static inline uint32_t reg(uintptr_t addr) {
    return *(const volatile uint32_t*)addr; // NOLINT(performance-no-int-to-ptr)
}
extern unsigned hwtype(void), subtype(void), os_id(void), ndless_rev(void), lcd_type(void);
extern unsigned available(unsigned);
extern void* allocate(unsigned);
extern void release(void*), read_manuf(void*, unsigned);
extern void* open_file(const char*, const char*);
extern unsigned write_file(const void*, unsigned, unsigned, void*);
extern int close_file(void*);
extern volatile int* error_number(void);

static int save(const char* path, const uint32_t* report) {
    char name[256];
    unsigned base = 0, i;
    for (i = 0; path[i]; i++) {
        if (i >= sizeof(name) - sizeof("board.tns"))
            return 1;
        name[i] = path[i];
        if (path[i] == '/' || path[i] == '\\')
            base = i + 1;
    }
    if (!base)
        return 1;
    for (i = 0; i < sizeof("board.tns"); i++)
        name[base + i] = "board.tns"[i];
    volatile int* err = error_number();
    *err = 0;
    void* f = open_file(name, "rb");
    if (f) {
        close_file(f);
        return 2;
    }
    if (*err != 2)
        return 3;
    f = open_file(name, "wb");
    if (!f)
        return 4;
    unsigned n = write_file(report, 1, 192, f);
    return close_file(f) || n != 192;
}

__attribute__((section(".start"))) int main(int argc, char** argv) {
    if (argc < 1 || !argv || !argv[0] || !hwtype() || subtype() > 1 || !available(336))
        return 5;
    uint32_t* raw = allocate(4096);
    if (!raw)
        return 6;
    for (unsigned i = 0; i < 1024; i++)
        ((volatile uint32_t*)raw)[i] = 0;
    read_manuf(raw, 4096);
    if (raw[0] != 0x796eb03cu || raw[0x818 / 4] != 0x4c9e5f91u) {
        release(raw);
        return 7;
    }
    uint32_t r[48];
    r[0] = 0x49424e50; /* PNBI */
    r[1] = 1;
    r[2] = reg(0x10000020u);
    r[3] = os_id();
    r[4] = ndless_rev();
    r[5] = subtype();
    r[6] = lcd_type();
    r[7] = reg(0x900a0000u);
    for (unsigned i = 0; i < 4; i++)
        r[8 + i] = reg(0xc0000000u + 4 * i);
    r[12] = reg(0xc0000018u);
    r[13] = reg(0x900f0020u);
    r[14] = raw[0];
    r[15] = raw[0x804 / 4];
    for (unsigned i = 0; i < 30; i++)
        r[16 + i] = raw[0x818 / 4 + i]; /* through backlight step, 0x88f */
    r[46] = r[47] = 0;
    release(raw);
    return save(argv[0], r);
}
