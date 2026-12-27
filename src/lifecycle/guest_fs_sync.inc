/* SPDX-License-Identifier: MIT
 * The caller supplies the linked symbol prefix. The guest ABI selects
 * the native services independently of that prefix. */
#include "../save_service/pn_guest_lifecycle64.h"

#define FN(type, address) ((type)(uintptr_t)(address))

static uint32_t word(uint32_t address) {
    return *(volatile uint32_t*)(uintptr_t)address;
}
static uint16_t half(uint32_t address) {
    return *(volatile uint16_t*)(uintptr_t)address;
}
static int ram(uint32_t address, uint32_t bytes) {
    return !(address & 3u) && address >= 0x10000000u && address <= PN_GUEST_RAM_END - bytes;
}

int32_t PNFS(sync)(struct PNFS(receipt) * r) {
    uint32_t cpsr;
    if (!r)
        return PNFS_CONTEXT;
    for (uint32_t i = 0; i < sizeof(*r) / sizeof(uint32_t); ++i)
        ((volatile uint32_t*)r)[i] = 0;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    /* Native lock operations may sleep. Never call from IRQ/FIQ, an exception
     * handler, or an IRQ-masked context that cannot complete native I/O. */
    if (((cpsr & 31u) != 0x13u && (cpsr & 31u) != 0x1fu) || (cpsr & 0xc0u))
        return r->result = PNFS_CONTEXT;
    r->task = FN(uint32_t (*)(void), PNG_CURRENT_TASK)();
    if (!ram(r->task, 16))
        return r->result = PNFS_CONTEXT;
    r->lock_status = FN(int32_t (*)(uint32_t), PNGL_VFS_TAKE)(2);
    if (r->lock_status)
        return r->result = PNFS_VFS_LOCK;

    r->mount = FN(uint32_t (*)(int32_t), PNGL_MOUNT_LOOKUP)(0);
    if (!ram(r->mount, 40) || !(word(r->mount + 12) & 1u) || word(r->mount + 16) != 1u ||
        half(r->mount + 20) != 0u) {
        r->result = PNFS_MOUNT;
        goto vfs_release;
    }
    uint32_t ops = word(r->mount);
    if (!ram(ops, 0x3c) || word(ops) != PNGL_REL_INIT || word(ops + 4) != PNGL_REL_MOUNT ||
        word(ops + 8) != PNGL_REL_UNMOUNT || word(ops + 0x38) != PNGL_REL_SYNC) {
        r->result = PNFS_DRIVER;
        goto vfs_release;
    }
    r->handle = half(r->mount + 22);
    /* The native lookup discards the list-mutex release status. Acquire
     * the drive explicitly so a failed release blocks publication. */
    r->list_lock = FN(int32_t (*)(void), PNGL_LIST_TAKE)();
    if (r->list_lock != 1) {
        r->result = PNFS_DRIVE_LOCK;
        goto vfs_release;
    }
    r->drive = FN(uint32_t (*)(uint16_t), PNGL_DRIVE_FIND)((uint16_t)r->handle);
    if (!ram(r->drive, 0x224))
        r->result = PNFS_DRIVE_STATE;
    else {
        r->drive_lock = FN(int32_t (*)(uint32_t), PNGL_DRIVE_TAKE)(r->drive);
        if (r->drive_lock != 1)
            r->result = PNFS_DRIVE_LOCK;
    }
    r->list_release = FN(int32_t (*)(void), PNGL_LIST_RELEASE)();
    if (r->list_release != 1) {
        r->release_fault = 1;
        if (!r->result)
            r->result = PNFS_DRIVE_RELEASE;
    }
    if (r->drive_lock != 1)
        goto vfs_release;
    if (r->result)
        goto drive_release;
    r->volume = word(r->drive + 8);
    if (!ram(r->volume, 0x70) || half(r->drive + 0x21c) != r->handle ||
        word(r->drive + 0x220) != 1u) {
        r->result = PNFS_DRIVE_STATE;
        goto drive_release;
    }
    r->commit_called = 1;
    r->commit_status = FN(int32_t (*)(uint32_t, uint32_t), PNGL_REL_COMMIT)(r->drive, 0);
    if (r->commit_status)
        r->result = PNFS_COMMIT;
drive_release:
    r->drive_release = FN(int32_t (*)(uint32_t), PNGL_DRIVE_RELEASE)(r->drive);
    if (r->drive_release != 1) {
        r->release_fault = 1;
        if (!r->result)
            r->result = PNFS_DRIVE_RELEASE;
    }
vfs_release:
    r->vfs_release = FN(int32_t (*)(uint32_t), PNGL_VFS_RELEASE)(2);
    if (r->vfs_release) {
        r->release_fault = 1;
        if (!r->result)
            r->result = PNFS_VFS_RELEASE;
    }
    return r->result;
}
