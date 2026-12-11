#include "rel31_file_service.h"

typedef int32_t (*rel_open)(uint16_t, const char *, uint16_t, uint16_t);
typedef int32_t (*rel_read)(int32_t, void *, int32_t);
typedef int32_t (*rel_write)(int32_t, const void *, int32_t);
typedef int32_t (*rel_seek)(int32_t, int32_t, int16_t);
typedef int32_t (*rel_close)(int32_t);
typedef int32_t (*rel_mount)(uint16_t, uint16_t);
typedef int32_t (*rel_unmount)(uint16_t);

/* These calls run the original ARM functions in the same execution stream.
 * A host callback must never recursively enter the ARM emulator. */
static int32_t file_open(uint32_t device, const char *path,
                         uint32_t flags, uint32_t mode)
{
    if (device || !path || flags != 2 || mode != 0x100) return PNSC_INVALID;
    return ((rel_open)(uintptr_t)PNSC_REL31_OPEN)(0, path, 2, 0x100);
}
static int32_t file_read(int32_t fd, void *buffer, uint32_t bytes)
{
    if (fd < 0 || !buffer || !bytes || bytes > PNSC_BUFFER_BYTES) return PNSC_INVALID;
    return ((rel_read)(uintptr_t)PNSC_REL31_READ)(fd, buffer, (int32_t)bytes);
}
static int32_t file_write(int32_t fd, const void *buffer, uint32_t bytes)
{
    if (fd < 0 || !buffer || !bytes || bytes > PNSC_BUFFER_BYTES) return PNSC_INVALID;
    return ((rel_write)(uintptr_t)PNSC_REL31_WRITE)(fd, buffer, (int32_t)bytes);
}
static int32_t file_seek(int32_t fd, int32_t offset, uint32_t origin)
{
    if (fd < 0 || origin > 2) return PNSC_INVALID;
    return ((rel_seek)(uintptr_t)PNSC_REL31_SEEK)(fd, offset, (int16_t)origin);
}
static int32_t file_close(int32_t fd)
{
    if (fd < 0) return PNSC_INVALID;
    return ((rel_close)(uintptr_t)PNSC_REL31_CLOSE)(fd);
}
int32_t pnsc_rel31_flush_file(int32_t fd)
{
    if (fd < 0) return PNSC_INVALID;
    return ((rel_close)(uintptr_t)PNSC_REL31_FLUSH)(fd);
}
int32_t pnsc_rel31_lease(void *opaque, uint32_t epoch)
{
    struct pnsc_rel31_owner *owner = opaque;
    return owner && owner->active && !owner->phase && epoch && owner->epoch == epoch
        ? PNSC_OK : PNSC_EPOCH;
}
int32_t pnsc_rel31_barrier(void *opaque)
{
    struct pnsc_rel31_owner *owner = opaque;
    if (!owner) return PNSC_INVALID;
    if (!owner->active || !owner->epoch || owner->phase || !owner->lower_sync) {
        owner->active = 0;
        return PNSC_STATE;
    }
    /* File handles are closed by stock_container before this transition.
     * This logical-backend fixture has no VBF instance to unmount. */
    owner->phase = 1;
    if (((rel_unmount)(uintptr_t)PNSC_REL31_UNMOUNT)(0)) goto failed;
    owner->phase = 2;
    if (owner->lower_sync(owner->lower)) goto failed;
    owner->phase = 3;
    if (((rel_mount)(uintptr_t)PNSC_REL31_MOUNT)(0, 0)) goto failed;
    owner->phase = 0;
    return PNSC_OK;
failed:
    owner->active = 0;
    return PNSC_IO;
}
int32_t pnsc_rel31_configure(struct pnsc_api *api, struct pnsc_rel31_owner *owner,
                           int32_t (*sync)(void *), void *lower, uint32_t epoch)
{
    if (!api || !owner || !sync || !epoch) return PNSC_INVALID;
    owner->epoch = epoch;
    owner->active = 1;
    owner->phase = 0;
    owner->lower_sync = sync;
    owner->lower = lower;
    api->open = file_open;
    api->read = file_read;
    api->write = file_write;
    api->seek = file_seek;
    api->close = file_close;
    api->barrier = pnsc_rel31_barrier;
    api->lease_valid = pnsc_rel31_lease;
    return PNSC_OK;
}
uint32_t pnsc_rel31_owner_bytes(void) { return sizeof(struct pnsc_rel31_owner); }
