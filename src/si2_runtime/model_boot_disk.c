/* SPDX-License-Identifier: MIT
 * Offline full-OS integration only. The transfer entry deliberately fails
 * unless the host model intercepts it in SI-2. SI-3 builds route through
 * the same-CPU resident gateway; this does not authorize hardware execution.
 */
#include "pnvb_block.h"

#if defined(PN_GUEST_CAS) && !PN_GUEST_CAS
#define PN_DISK_SET_PRIVATE 0x10495204u
#define PN_DISK_REGISTER 0x10494c0cu

/* Reuse the native ZIPFS helper also used to mount H and J. */
int pnsi_mount_resources(void) {
    typedef int (*mount_zip_fn)(const char *, const char *);
    return ((mount_zip_fn)0x1007d600u)("E", "A:/phoe-os.tco2");
}
#else
#define PN_DISK_SET_PRIVATE 0x10496224u
#define PN_DISK_REGISTER 0x10495c2cu
#endif

#ifdef PN_SI3_RESIDENT
extern int pnsi_resident_transfer(void *, uint32_t, uint32_t, void *, uint32_t);
#endif

static pnvb_device device;
static uint32_t registered_handles[2];
static uint16_t logical_index;
volatile uint32_t pnsi_sectors = 15555u;
volatile uint32_t pnsi_stage;
volatile int32_t pnsi_result;

__attribute__((noinline))
int pnsi_model_transfer(void *opaque, uint32_t op, uint32_t lba,
                        void *buffer, uint32_t count) {
#ifdef PN_SI3_RESIDENT
    return pnsi_resident_transfer(opaque, op, lba, buffer, count);
#else
    (void)opaque; (void)op; (void)lba; (void)buffer; (void)count;
    return -1;
#endif
}
static int disk_open(uint16_t h, const void *name, const void *init) {
    typedef int (*set_private_fn)(uint16_t, void *, uint32_t);
    unsigned slot;
    if (!init || *(const uint16_t *)init != 0)
        return PNVB_BAD_ARGUMENT;
    for (slot = 0; slot < 2; ++slot)
        if (registered_handles[slot] == 0xffffffffu) break;
    if (slot == 2 || registered_handles[0] == h || registered_handles[1] == h)
        return PNVB_BAD_ARGUMENT;
    int r = pnvb_fx_open(0, name, init);
    /* Native VFS I/O resolves a descriptor through this private pointer.
     * The original FX open allocates two bytes and registers the disk index;
     * our single disk keeps that index in static storage for the boot life.
     */
    if (!r) r = ((set_private_fn)PN_DISK_SET_PRIVATE)(h, &logical_index, 0);
    if (!r) registered_handles[slot] = h;
    return r;
}
static int registered(uint16_t h) {
    return h == registered_handles[0] || h == registered_handles[1];
}
static int disk_close(uint16_t h) {
    if (!registered(h)) return PNVB_NO_DISK;
    int r = pnvb_fx_close(0);
    if (!r) {
        for (unsigned slot = 0; slot < 2; ++slot)
            if (registered_handles[slot] == h) registered_handles[slot] = 0xffffffffu;
    }
    return r;
}
static int disk_io(uint16_t h, uint32_t lba, void *p, uint16_t n, uint32_t read) {
    return registered(h) ? pnvb_fx_io(0, lba, p, n, read) : PNVB_NO_DISK;
}
static int disk_ioctl(uint16_t h, uint16_t op, void *p) {
    return registered(h) ? pnvb_fx_ioctl(0, op, p) : PNVB_NO_DISK;
}
static int disk_status(uint16_t h) {
    return registered(h) ? pnvb_fx_status(0) : PNVB_NO_DISK;
}
int pnsi_register_disk(const char *unused_name) {
    typedef int (*register_fn)(const char *, const uint32_t *, const uint16_t *);
    static const uint32_t callbacks[] = {
        (uint32_t)disk_open, (uint32_t)disk_close, (uint32_t)disk_io,
        (uint32_t)disk_ioctl, (uint32_t)disk_status
    };
    (void)unused_name;
    registered_handles[0] = registered_handles[1] = 0xffffffffu;
    logical_index = 0;
    pnsi_stage = 1;
    /* The real RTOS uses a virtual stack near 0x18010000. The model transport
     * checks each translated physical page against installed RAM; this broad VA
     * interval is not a physical mapping or a hardware permission boundary. */
    int r = pnvb_init(&device, pnsi_model_transfer, 0, pnsi_sectors,
                     0x10000000u, 0x20000000u);
    if (!r) r = pnvb_bind(&device);
    if (!r) {
        pnsi_stage = 2;
        r = ((register_fn)PN_DISK_REGISTER)("fx0", callbacks, &logical_index);
        /* The original startup mount table requests the partition alias.
         * Both names refer to the same logical disk, with native VFS handles.
         */
        if (!r) r = ((register_fn)PN_DISK_REGISTER)("fx000", callbacks, &logical_index);
    }
    pnsi_result = r;
    pnsi_stage = r ? 0x80000003u : 3;
    return r;
}
