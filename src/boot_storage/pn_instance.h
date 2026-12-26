/* SPDX-License-Identifier: MIT */
#ifndef PN_INSTANCE_H
#define PN_INSTANCE_H
static inline unsigned pn_ascii_fold(unsigned c) {
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}
static inline int pn_stem_ok(const char* s, unsigned n) {
    if (!n || n > 24 || *s == ' ' || *s == '.' || s[n - 1] == ' ' || s[n - 1] == '.')
        return 0;
    for (unsigned i = 0; i < n; i++) {
        unsigned c = pn_ascii_fold((unsigned char)s[i]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.' || c == ' '))
            return 0;
    }
    return 1;
}
static inline unsigned pn_disk_stem(const char* name) {
    unsigned n = 0;
    while (n <= 24 && name[n])
        n++;
    return pn_stem_ok(name, n) ? n : 0;
}
/* Both SRAM and stock bindings derive the disk from the very same queue. */
static inline int pn_instance_path(char out[128], const char* queue) {
    unsigned n = 0;
    while (n < 128 && queue[n])
        n++;
    if (n < 16 || n >= 128 || queue[0] != 'A' || queue[1] != ':' || queue[2] != '\\')
        return 0;
    for (unsigned i = 0; i < 6; ++i)
        if (queue[n - 6 + i] != "\\nest\\"[i])
            return 0;
    unsigned end = n - 6, dir = end;
    while (dir && queue[dir - 1] != '\\')
        --dir;
    if (dir < 8 || !pn_stem_ok(queue + dir, end - dir) || end + sizeof("\\disk.pnvd.tns") > 128)
        return 0;
    for (unsigned i = 0; i < 6; ++i)
        if (pn_ascii_fold((unsigned char)queue[dir - 6 + i]) != (unsigned)"\\boot\\"[i])
            return 0;
    for (unsigned i = 0; i < end; ++i)
        out[i] = queue[i];
    for (unsigned i = 0; i < sizeof("\\disk.pnvd.tns"); ++i)
        out[end + i] = "\\disk.pnvd.tns"[i];
    return 1;
}
#endif
