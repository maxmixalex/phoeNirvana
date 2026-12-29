/* SPDX-License-Identifier: MIT
 * Boot Manager only, while the stock filesystem is mounted. The caller
 * closes its streams before changing the length, and owns crash recovery.
 */
#include <stdint.h>

extern void* pn_fopen(const char*, const char*);
extern int pn_fseek(void*, long, int), pn_fclose(void*);
extern long tell_file(void*);
extern int pn_nu_open(char*, unsigned, unsigned);
extern int pn_nu_close(int);
extern int pn_nu_truncate(int, long);

int pn_file_size(const char* path) {
    if (!path)
        return -1;
    void* f = pn_fopen(path, "rb");
    if (!f)
        return -1;
    long size = pn_fseek(f, 0, 2) ? -1 : tell_file(f);
    return pn_fclose(f) || (unsigned long)size > INT32_MAX ? -1 : (int)size;
}

/* Accept a replay only if the exact requested length is already visible.
 * The first use is on the journal's disposable final byte, before touching
 * the source disk. Legacy Ndless provides these calls but has no
 * _nl_hassyscall extension. No create, implicit truncate or raw media I/O. */
int pn_shrink_file(const char* path, unsigned before, unsigned after) {
    if (!path || path[0] != '/' || !after || after > before || before > INT32_MAX)
        return -1;
    char native[256];
    native[0] = 'A';
    native[1] = ':';
    const char* src = path;
    unsigned n = 2;
    while (*src && n < sizeof(native) - 1) {
        native[n++] = *src == '/' ? '\\' : *src;
        ++src;
    }
    if (*src)
        return -1;
    native[n] = 0;
    int size = pn_file_size(path);
    if (size == (int)after)
        return 0;
    if (size != (int)before)
        return -1;
    /* Nucleus read/write on an existing file. The POSIX and stdio layers
     * use different flag values and descriptors. */
    int fd = pn_nu_open(native, 2, 0);
    if (fd < 0)
        return -1;
    int rc = pn_nu_truncate(fd, after);
    if (pn_nu_close(fd) || rc)
        return -1;
    return pn_file_size(path) == (int)after ? 0 : -1;
}
