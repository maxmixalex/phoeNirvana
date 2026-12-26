/* SPDX-License-Identifier: MIT
 * First-generation CX Ndless storage check. All writes are confined to a
 * scratch file in a directory whose creation succeeded in this invocation. */
#include <stdint.h>
#include "pn_instance.h"

extern int cx_guest_files(void* file, unsigned mib);
extern unsigned hwtype(void), subtype(void), available(unsigned);
extern void* open_file(const char*, const char*);
extern unsigned read_file(void*, unsigned, unsigned, void*);
extern unsigned write_file(const void*, unsigned, unsigned, void*);
extern int close_file(void*), flush_file(void*), seek_file(void*, long, int);
extern long tell_file(void*);
extern int new_dir(const char*, unsigned), rm_dir(const char*), rm_file(const char*);
extern volatile int* error_number(void);
extern unsigned interrupts(unsigned);
extern void dialog(unsigned, const void*, const void*, const char**);

static int show(int rc, const char* text) {
    const char* opts[] = {"DLG", 0};
    uint16_t msg[96];
    unsigned i = 0;
    while (*text && i < 95)
        msg[i++] = (uint8_t)*text++;
    msg[i] = 0;
    unsigned saved = interrupts(0);
    dialog(0, u"phoeNirvana   /   CX storage", msg, opts);
    interrupts(saved);
    return rc;
}

static uint32_t word(const uint8_t* p) {
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Read PNST and selected REL fields, resource prefixes and the last byte. Never
 * mount, recover, truncate or rewrite the user's virtual disk. */
static int inspect(void* f) {
    uint8_t buf[112];
    if (read_file(buf, 1, 56, f) != 56)
        return -1;
    const char* tag = "PNSTX03";
    for (unsigned i = 0; i < 8; i++)
        if (buf[i] != (uint8_t)tag[i])
            return -2;
    unsigned mib = buf[47], sectors = mib * 512;
    if (buf[46] != 2)
        return -3;
    if (!mib || mib > 80 || (mib & 15) || word(buf + 8) != 3 || word(buf + 12) != 2048 ||
        word(buf + 16) != 2048 || word(buf + 20) != sectors || word(buf + 24) != 4 ||
        word(buf + 28) != 22528)
        return -2;
    if (seek_file(f, 22528, 0) || read_file(buf, 1, sizeof buf, f) != sizeof buf)
        return -4;
    if (word(buf + 64) != 0x5453414d || word(buf + 68) != 0x010d047e || word(buf + 72) != 2048 ||
        word(buf + 76) != sectors || word(buf + 96) != mib / 16 + 1)
        return -5;
    if (seek_file(f, 0, 2) || tell_file(f) != (long)(22528 + sectors * 2048) ||
        seek_file(f, (long)(22528 + sectors * 2048 - 1), 0) || read_file(buf, 1, 1, f) != 1)
        return -6;
    if (cx_guest_files(f, mib))
        return -9;
    return (int)mib;
}

static int probe_disk(const char* path) {
    volatile int* err = error_number();
    *err = 0;
    void* f = open_file(path, "rb");
    if (!f)
        return *err == 2 ? 0 : -7;
    int n = inspect(f);
    return close_file(f) ? -8 : n;
}

static uint8_t sample(unsigned block, unsigned i) {
    return (uint8_t)(block * 31 + i * 7 + (i >> 4));
}

static int write_read(const char* path) {
    uint8_t block[512];
    void* f = open_file(path, "wb");
    if (!f)
        return 1;
    int rc = 0;
    for (unsigned b = 0; b < 16; b++) {
        for (unsigned i = 0; i < sizeof block; i++)
            block[i] = sample(b, i);
        if (write_file(block, 1, sizeof block, f) != sizeof block) {
            rc = 2;
            break;
        }
    }
    if (!rc && flush_file(f))
        rc = 3;
    if (close_file(f) && !rc)
        rc = 4;
    if (!rc) {
        f = open_file(path, "rb");
        if (!f)
            rc = 5;
        else {
            for (unsigned b = 0; !rc && b < 16; b++) {
                if (read_file(block, 1, sizeof block, f) != sizeof block) {
                    rc = 6;
                    break;
                }
                for (unsigned i = 0; i < sizeof block; i++)
                    if (block[i] != sample(b, i)) {
                        rc = 7;
                        break;
                    }
            }
            if (close_file(f) && !rc)
                rc = 8;
        }
    }
    if (rm_file(path))
        return 9;
    return rc;
}

static void copy(char* dst, const char* src) {
    do {
        *dst++ = *src;
    } while (*src++);
}
static int test_folder(char* path, unsigned dir) {
    char* base = path + dir;
    char sep = path[dir - 1];
    copy(base, "pn-cx-test");
    if (new_dir(path, 0700) != 0)
        return 10;
    base[10] = sep;
    copy(base + 11, "probe.tns");
    int rc = write_read(path);
    base[10] = 0;
    return rm_dir(path) ? 11 : rc;
}

__attribute__((section(".start"))) int main(int argc, char** argv) {
    if (argc < 1 || !argv || !argv[0] || !available(14) || !available(30))
        return 1;
    if (!hwtype() || subtype() != 0)
        return show(1, "Use a non-CAS CX.");
    static const uint8_t ids[] = {0, 1, 2, 3, 15, 16, 19, 33, 61, 69, 89};
    for (unsigned i = 0; i < sizeof ids; i++)
        if (!available(ids[i]))
            return show(1, "Required file calls unavailable.");
    char path[256];
    unsigned n = 0, dir = 0;
    const char* src = argv[0];
    for (; src[n]; n++) {
        if (n >= sizeof path - 24)
            return show(1, "Move the program to a shorter path.");
        path[n] = src[n];
        if (path[n] == '/' || path[n] == '\\')
            dir = n + 1;
    }
    if (!dir || n < dir + 5 || !pn_stem_ok(src + dir, n - dir - 4) || src[n - 4] != '.' ||
        pn_ascii_fold(src[n - 3]) != 't' || pn_ascii_fold(src[n - 2]) != 'n' ||
        pn_ascii_fold(src[n - 1]) != 's')
        return show(1, "Use a short program name such as cxcheck.tns.");
    copy(path + n - 4, ".pnsc.tns");
    int disk = probe_disk(path);
    if (disk < 0) {
        if (disk == -9)
            return show(2, "Cannot read resources. Use a fresh disk.");
        if (disk == -3)
            return show(2, "Expected a non-CAS virtual disk.");
        if (disk == -6)
            return show(2, "Disk length or last byte read failed.");
        if (disk == -7)
            return show(2, "Cannot open the virtual disk.");
        if (disk == -4 || disk == -5)
            return show(2, "REL master read or layout failed.");
        return show(2, "Virtual disk header or read failed.");
    }
    int rc = test_folder(path, dir);
    if (rc == 10)
        return show(3, "Cannot create pn-cx-test. Check free space or an existing folder.");
    if (rc == 9 || rc == 11)
        return show(4, "Cleanup failed. Check pn-cx-test.");
    if (rc) {
        char err[32];
        copy(err, "File test failed at step 0.");
        err[25] = (char)('0' + rc);
        return show(5, err);
    }
    if (!disk)
        return show(0, "8 KiB write, flush and read OK. No matching disk found.");
    char ok[64];
    copy(ok, "00 MiB resources OK. 8 KiB write, flush and read OK.");
    unsigned tens = (unsigned)(((uint64_t)disk * 0xcccccccdU) >> 35);
    ok[0] = (char)('0' + tens);
    ok[1] = (char)('0' + disk - 10 * tens);
    return show(0, ok);
}
