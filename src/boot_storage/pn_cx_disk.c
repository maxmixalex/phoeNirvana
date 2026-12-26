/* SPDX-License-Identifier: MIT */
#include "pn_cx_disk.h"
#include "pn_instance.h"

static uint32_t word(const uint8_t* p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static int dot(const char* p, unsigned n) {
    return n == 0 || (p[0] == '.' && (n == 1 || (n == 2 && p[1] == '.')));
}
int pn_cx_disk_paths(char out[128], char* queue, const char* launcher, const char* name) {
    if (!out || !launcher || launcher[0] != 'A' || launcher[1] != ':' || launcher[2] != '\\')
        return 0;
    unsigned dir = 3, i = 3;
    for (; i < 256 && launcher[i]; i++) {
        if ((uint8_t)launcher[i] < 32 || launcher[i] == '/' || launcher[i] == ':')
            return 0;
        if (launcher[i] == '\\') {
            if (dot(launcher + dir, i - dir))
                return 0;
            dir = i + 1;
        }
    }
    unsigned stem = name ? pn_disk_stem(name) : 0;
    if (!stem)
        return 0;
    if (i == 256 || dot(launcher + dir, i - dir) ||
        dir + 5 + stem + sizeof("\\disk.pnvd.tns") > 128)
        return 0;
    char local[128];
    if (!queue)
        queue = local;
    for (i = 0; i < dir; ++i)
        queue[i] = launcher[i];
    for (i = 0; i < 5; ++i)
        queue[dir + i] = "boot\\"[i];
    for (i = 0; i < stem; ++i)
        queue[dir + 5 + i] = name[i];
    for (i = 0; i < sizeof("\\nest\\"); ++i)
        queue[dir + 5 + stem + i] = "\\nest\\"[i];
    for (i = 0; i < 128; ++i)
        out[i] = 0;
    if (!pn_instance_path(out, queue))
        return 0;
    return 1;
}

int pn_cx_bind_named_disk(uint8_t* pages, uint32_t bytes, const struct pn_cx_binding* layout,
                          const uint8_t selected[32], const char* launcher, const char* name) {
    if (!pages || !layout || !selected || !launcher || bytes != layout->bytes || bytes < 152)
        return -1;
    uint32_t at = layout->identity, path = layout->path;
    if (at > bytes - 24 || path > bytes - 128 || (at < path + 128 && path < at + 24))
        return -1;
    for (unsigned i = 0; i < 24; i++)
        if (pages[at + i] != layout->initial[i])
            return -1;
    /* The first fifteen UUID bytes identify the family. The last byte
     * names the MiB size, independently of the chosen template capacity. */
    for (unsigned i = 0; i < 15; i++)
        if (selected[i] != layout->initial[i])
            return -2;
    uint32_t n = word(selected + 16);
    if (!n || n % 8192 || n > 40960 || selected[15] != n / 512 ||
        word(selected + 20) != 22528 + 2048 * n || word(selected + 24) != 1 || word(selected + 28))
        return -2;
    char dest[128];
    if (!pn_cx_disk_paths(dest, 0, launcher, name))
        return -3;
    for (unsigned i = 0; i < 16; i++)
        pages[at + i] = selected[i];
    for (unsigned i = 0; i < 4; i++) {
        pages[at + 16 + i] = selected[24 + i];
        pages[at + 20 + i] = selected[16 + i];
    }
    for (unsigned i = 0; i < sizeof(dest); i++)
        pages[path + i] = (uint8_t)dest[i];
    return 0;
}
