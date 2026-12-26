/* SPDX-License-Identifier: MIT */
#ifndef PN_INSTANCE_H
#define PN_INSTANCE_H
/* The legacy queue is <folder>\nest\. A named volume uses
 * <folder>\pn-<stem>\nest\. Its journal and recovery files therefore
 * stay separate even for two identical clones of one factory volume.
 * The name travels in the existing checked Nest record. No extra SRAM. */
#define PN_NAMED_VOLUME 0x80u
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
    while (n < 34 && name[n])
        n++;
    if (n <= 9 || n == 34 || !pn_stem_ok(name, n - 9))
        return 0;
    for (unsigned i = 0; i < 9; i++)
        if (pn_ascii_fold((unsigned char)name[n - 9 + i]) != (unsigned char)".pnsc.tns"[i])
            return 0;
    return n - 9;
}
static inline int pn_default_disk(const char* name, unsigned stem) {
    if (stem != 4)
        return 0;
    for (unsigned i = 0; i < 4; i++)
        if (pn_ascii_fold((unsigned char)name[i]) != (unsigned char)"disk"[i])
            return 0;
    return 1;
}
/* queue is the normalized native root captured by the launcher. */
static inline int pn_instance_path(char out[128], const char* queue, unsigned named) {
    unsigned n = 0;
    while (n < 256 && queue[n])
        n++;
    if (n < 8 || n == 256 || queue[0] != 'A' || queue[1] != ':' || queue[2] != '\\')
        return 0;
    for (unsigned i = 0; i < 6; i++)
        if (queue[n - 6 + i] != "\\nest\\"[i])
            return 0;
    const char* stem = "disk";
    unsigned len = 4, dir = n - 5;
    if (named) {
        unsigned end = dir - 1;
        dir = end;
        while (dir && queue[dir - 1] != '\\')
            --dir;
        if (dir < 3 || end - dir <= 3 || queue[dir] != 'p' || queue[dir + 1] != 'n' ||
            queue[dir + 2] != '-')
            return 0;
        stem = queue + dir + 3;
        len = end - dir - 3;
        /* pn_disk_stem and pn_default_disk already ran before capture.
         * Decode only the bounded directory field from that checked handoff. */
        if (len > 24)
            return 0;
    }
    if (dir + len + sizeof(".pnsc.tns") > 128)
        return 0;
    for (unsigned i = 0; i < dir; i++)
        out[i] = queue[i];
    for (unsigned i = 0; i < len; i++)
        out[dir + i] = stem[i];
    for (unsigned i = 0; i < sizeof(".pnsc.tns"); i++)
        out[dir + len + i] = ".pnsc.tns"[i];
    return 1;
}
#endif
