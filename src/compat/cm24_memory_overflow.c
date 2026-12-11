/* SPDX-License-Identifier: MIT
 * Conditional CM24 native-pool overflow module. No hook is enabled by this file.
 * The caller must first prove that the supplied physical extent is no longer
 * owned by fonts/other OS consumers. This module does not establish that proof.
 */
#include <stdint.h>

#define NATIVE_CREATE ((int (*)(void *, const char *, void *, uint32_t, uint32_t, uint32_t))0x103a92b8u)
#define NATIVE_ALLOCATE ((int (*)(void *, void **, uint32_t, uint32_t))0x103a9404u)
#define NU_NO_MEMORY (-32)

uint32_t pnmp_control[17];
uint32_t pnmp_ready;
uint32_t pnmp_default_successes, pnmp_overflow_successes, pnmp_overflow_failures;

/* Called once from a serialized installation boundary, before malloc is hooked.
 * A second installation never registers the same descriptor twice. */
int pnmp_init(uint32_t start, uint32_t bytes) {
    if (pnmp_ready || (start & 4095u) || (bytes & 4095u) || bytes < 4096u ||
        start < 0x10c64000u || start > 0x1130c000u || bytes > 0x1130c000u - start)
        return -1;
    uintptr_t control = (uintptr_t)pnmp_control;
    if (control < start + bytes && control + sizeof(pnmp_control) > start)
        return -1;
    int status = NATIVE_CREATE(pnmp_control, "PNFONT", (void *)(uintptr_t)start,
                               bytes, 16u, 6u);
    if (!status) pnmp_ready = 1u;
    return status;
}

/* Replacement for only the BL at original malloc+0x40 (0x10421160).
 * Keep the original fixed-partition path and default dynamic-pool preference.
 * Retry exactly NU_NO_MEMORY with NU_NO_SUSPEND; other native statuses, invalid
 * requests and suspension semantics remain owned by the original implementation.
 * Both allocation attempts use the native allocator's own lock. Nothing is
 * allocated recursively, and free continues to dispatch by the block owner.
 */
int pnmp_overflow_allocate(void *original_pool, void **out, uint32_t bytes,
                           uint32_t suspend) {
    int status = NATIVE_ALLOCATE(original_pool, out, bytes, suspend);
    if (!status) {
        ++pnmp_default_successes;
        return 0;
    }
    if (status != NU_NO_MEMORY || suspend || !bytes || !pnmp_ready ||
        original_pool == (void *)pnmp_control)
        return status;
    status = NATIVE_ALLOCATE(pnmp_control, out, bytes, 0u);
    if (!status) ++pnmp_overflow_successes;
    else ++pnmp_overflow_failures;
    return status;
}
