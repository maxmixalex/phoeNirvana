/* SPDX-License-Identifier: MIT
 * Read the running document only. Probe memory owned by this process, then
 * return all of it before opening the UI. No volume or boot transition.
 */
#include <stdint.h>
#include "cx_stage.h"

extern unsigned hwtype(void), subtype(void), available(unsigned);
extern unsigned interrupts(unsigned);
extern void dialog(unsigned, const void*, const void*, const char**);

static int show(int rc, const char* text) {
    const char* opts[] = {"DLG", 0};
    uint16_t msg[96];
    unsigned n = 0;
    while (*text && n < 95)
        msg[n++] = (uint8_t)*text++;
    msg[n] = 0;
    unsigned old = interrupts(0);
    dialog(0, u"phoeNirvana   /   CX RAM", msg, opts);
    interrupts(old);
    return rc;
}

static int probe(const char* path, const char* name, unsigned bytes) {
    struct cx_stage stage = {0};
    int rc = cx_stage_probe(&stage, path, name, bytes);
    if (rc)
        return rc;
    const uint8_t* file = stage.data;
    if (stage.size < 36 || file[0] != 'Z' || file[1] != 'e' || file[2] != 'h' || file[3] != 'n') {
        cx_stage_release(&stage);
        return CX_STAGE_READ;
    }
    /* Distinct page markers exercise the entire allocation without writing
     * a second 23 MiB buffer. The loaded image is no longer required. */
    volatile uint32_t* ram = (volatile uint32_t*)stage.data;
    for (unsigned i = 0; i < bytes / 4; i += 1024)
        ram[i] = i + 1;
    for (unsigned i = 0; i < bytes / 4; i += 1024)
        if (ram[i] != i + 1) {
            rc = CX_STAGE_MAPPING;
            break;
        }
    cx_stage_release(&stage);
    return rc;
}
__attribute__((section(".start"))) int main(int argc, char** argv) {
    if (argc < 1 || !argv || !argv[0] || !available(14) || !available(30))
        return 1;
    if (!hwtype() || subtype() != 0)
        return show(1, "Use a first-generation CX.");
    if (!available(0) || !available(1) || !available(3) || !available(5) || !available(6) ||
        !available(33) || !available(89))
        return show(1, "Missing Ndless file or memory service.");
    const char* path = argv[0];
    const char* name = path;
    for (unsigned i = 0; i < 256 && path[i]; i++)
        if (path[i] == '/' || path[i] == '\\')
            name = path + i + 1;
    int rc = probe(path, name, 23u << 20);
    if (!rc)
        return show(0, "23 MiB OK. File read, RAM mapped and released.");
    if (rc == CX_STAGE_ALLOC) {
        rc = probe(path, name, 12u << 20);
        if (!rc)
            return show(0, "12 MiB OK. No 23 MiB block. RAM released.");
    }
    if (rc == CX_STAGE_ALLOC)
        return show(1, "No 12 MiB or 23 MiB block available.");
    if (rc == CX_STAGE_MAPPING)
        return show(1, "RAM mapping or page check failed.");
    return show(1, "Could not read this document. Keep the .tns extension.");
}
