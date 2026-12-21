#include <stddef.h>
#include <stdint.h>
typedef uint32_t word __attribute__((__may_alias__));

void* memcpy(void* d, const void* s, size_t n) {
    unsigned char* p = d;
    const unsigned char* q = s;
#ifdef PN_COMPRESSED_FAST_MEMORY
    /* The boot image and its checksum state normally share word alignment.
     * Never issue an unaligned ARM926 word access or read past the source.
     * The mismatched-alignment path keeps ordinary byte-copy semantics. */
    if (!(((uintptr_t)p ^ (uintptr_t)q) & 3u)) {
        while (n && ((uintptr_t)p & 3u)) {
            *p++ = *q++;
            --n;
        }
        while (n >= 16u) {
            ((word*)p)[0] = ((const word*)q)[0];
            ((word*)p)[1] = ((const word*)q)[1];
            ((word*)p)[2] = ((const word*)q)[2];
            ((word*)p)[3] = ((const word*)q)[3];
            p += 16;
            q += 16;
            n -= 16;
        }
        while (n >= 4u) {
            *(word*)p = *(const word*)q;
            p += 4;
            q += 4;
            n -= 4;
        }
    }
#endif
    while (n--)
        *p++ = *q++;
    return d;
}
void* memmove(void* d, const void* s, size_t n) {
    unsigned char* p = d;
    const unsigned char* q = s;
    /* ARM926 permits only aligned word transfers here. Different alignment
     * stays on the byte path; equal alignment copies the bounded prefix/tail
     * before whole words. may_alias retains byte-storage aliasing semantics. */
    if ((uintptr_t)p < (uintptr_t)q) {
        if (!(((uintptr_t)p ^ (uintptr_t)q) & 3u)) {
            while (n && ((uintptr_t)p & 3u)) {
                *p++ = *q++;
                --n;
            }
#if defined(PN_COMPRESSED_FAST_MEMORY) && defined(__arm__) && !defined(__thumb__)
            /* All reads in this burst precede all writes, including when
             * the source and destination are less than 32 bytes apart. */
            while (n >= 32u) {
                __asm__ volatile("ldmia %1!, {r3-r10}\n stmia %0!, {r3-r10}"
                                 : "+&r"(p), "+&r"(q)
                                 :
                                 : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "memory");
                n -= 32u;
            }
#endif
            while (n >= 4u) {
                *(word*)p = *(const word*)q;
                p += 4;
                q += 4;
                n -= 4u;
            }
        }
        while (n--)
            *p++ = *q++;
    } else {
        p += n;
        q += n;
        if (!(((uintptr_t)p ^ (uintptr_t)q) & 3u)) {
            while (n && ((uintptr_t)p & 3u)) {
                *--p = *--q;
                --n;
            }
#if defined(PN_COMPRESSED_FAST_MEMORY) && defined(__arm__) && !defined(__thumb__)
            /* All reads in this burst precede all writes, including when
             * the source and destination are less than 32 bytes apart. */
            while (n >= 32u) {
                __asm__ volatile("ldmdb %1!, {r3-r10}\n stmdb %0!, {r3-r10}"
                                 : "+&r"(p), "+&r"(q)
                                 :
                                 : "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "memory");
                n -= 32u;
            }
#endif
            while (n >= 4u) {
                p -= 4;
                q -= 4;
                *(word*)p = *(const word*)q;
                n -= 4u;
            }
        }
        while (n--)
            *--p = *--q;
    }
    return d;
}
void* memset(void* d, int c, size_t n) {
    unsigned char* p = d;
#ifdef PN_COMPRESSED_FAST_MEMORY
    uint32_t value = (unsigned char)c;
    value |= value << 8;
    value |= value << 16;
    while (n && ((uintptr_t)p & 3u)) {
        *p++ = (unsigned char)c;
        --n;
    }
    while (n >= 16u) {
        ((word*)p)[0] = value;
        ((word*)p)[1] = value;
        ((word*)p)[2] = value;
        ((word*)p)[3] = value;
        p += 16;
        n -= 16;
    }
    while (n >= 4u) {
        *(word*)p = value;
        p += 4;
        n -= 4;
    }
#endif
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}
