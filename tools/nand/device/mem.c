/* SPDX-License-Identifier: MIT */
#include <stddef.h>
void* memset(void* p, int v, size_t n) {
    volatile unsigned char* q = p;
    while (n--)
        *q++ = (unsigned char)v;
    return p;
}
void __aeabi_memclr(void* p, size_t n) {
    memset(p, 0, n);
}
void __aeabi_memclr4(void* p, size_t n) {
    memset(p, 0, n);
}
void __aeabi_memclr8(void* p, size_t n) {
    memset(p, 0, n);
}
void __aeabi_memset(void* p, size_t n, int v) {
    memset(p, v, n);
}
void __aeabi_memset4(void* p, size_t n, int v) {
    memset(p, v, n);
}
void __aeabi_memset8(void* p, size_t n, int v) {
    memset(p, v, n);
}
