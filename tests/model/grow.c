#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "disk_grow.h"
static FILE *source, *out;
static int read_at(void* ignored, unsigned at, unsigned n, uint8_t* p) {
    (void)ignored;
    return !fseek(source, at * 2048, SEEK_SET) && fread(p, 2048, n, source) == n;
}
static int append(void* ignored, const uint8_t* p, unsigned n) {
    (void)ignored;
    return fwrite(p, 2048, n, out) == n;
}
static uint8_t block[65536];
int main(int argc, char** argv) {
    if (argc != 4)
        return 1;
    source = fopen(argv[1], "rb");
    if (!source || !read_at(0, 0, 1, block))
        return 2;
    unsigned target = atoi(argv[2]);
    uint32_t a[8] = {0}, b[8] = {0};
    memcpy(a, block + 32, 16);
    memcpy(a + 4, block + 20, 4);
    memcpy(b, a, 16);
    ((uint8_t*)b)[15] = target;
    b[4] = target * 512;
    struct pn_copy_io io = {read_at, append, 0};
    out = fopen(argv[3], "wbx");
    if (!out)
        return 3;
    /* Even a mismatched generated table must not convert guest families. */
    uint8_t foreign[32];
    memcpy(foreign, b, sizeof(foreign));
    foreign[14] ^= 3;
    if (pn_grow(&io, block, (uint8_t*)a, foreign) || ftell(out) != 0)
        abort();
    int ok = pn_grow(&io, block, (uint8_t*)a, (uint8_t*)b);
    if (fclose(out) || !ok) {
        remove(argv[3]);
        return 4;
    }
    return 0;
}
