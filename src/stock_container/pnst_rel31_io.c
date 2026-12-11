/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_io.h"
#include "rel31_file_service.h"

static void zero(void *data, uint32_t n) {
    uint8_t *p = data; while (n--) *p++ = 0;
}
static void copy(void *to, const void *from, uint32_t n) {
    uint8_t *d = to; const uint8_t *s = from; while (n--) *d++ = *s++;
}
static int equal(const void *left, const void *right, uint32_t n) {
    const uint8_t *a = left, *b = right;
    while (n--) if (*a++ != *b++) return 0;
    return 1;
}
static int32_t fail(struct pnst_rel31_owner *o, int32_t error, int32_t native) {
    o->last_error = error; o->last_native_result = native;
    o->active = 0; o->busy = 0; return -1;
}
static struct pnst_rel31_owner *begin(void *opaque) {
    struct pnst_rel31_binding *b = opaque;
    struct pnst_rel31_owner *o;
    if (!b || !(o = b->owner) || !o->active || o->busy || b->epoch != o->epoch)
        return NULL; /* A stale request must not poison the new owner's lease. */
    if (o->lease(o->lease_owner, o->epoch)) {
        fail(o, PNST_STATE, -1); return NULL;
    }
    o->busy = 1; return o;
}
static int32_t finish(struct pnst_rel31_owner *o) {
    if (o->lease(o->lease_owner, o->epoch)) return fail(o, PNST_STATE, -1);
    o->busy = 0; return 0;
}
static int separate(const void *data, uint32_t bytes, const void *owned, uint32_t owned_bytes) {
    uintptr_t lo = (uintptr_t)data, base = (uintptr_t)owned;
    return data && lo <= UINTPTR_MAX - bytes &&
           (lo + bytes <= base || lo >= base + owned_bytes);
}
static int allowed(struct pnst_rel31_binding *b, uint32_t off, const void *data, uint32_t n) {
    struct pnst_rel31_owner *o = b->owner;
    return n && n <= PNST_MAX_PAYLOAD_BYTES && o->size_known &&
           off <= o->file_bytes && n <= o->file_bytes - off &&
           separate(data, n, o, (uint32_t)sizeof(*o)) &&
           separate(data, n, b, (uint32_t)sizeof(*b)) &&
           separate(data, n, o->native, (uint32_t)sizeof(*o->native));
}
static void increment(uint32_t *counter) { if (*counter != 0xffffffffu) ++*counter; }

static int32_t read_at(void *opaque, uint32_t off, void *data, uint32_t bytes) {
    struct pnst_rel31_owner *o = begin(opaque); int32_t result;
    if (!o) return -1;
    if (!allowed(opaque, off, data, bytes)) return fail(o, PNST_INVALID, -1);
    result = o->native->seek(o->fd, (int32_t)off, 0);
    if (result != (int32_t)off) return fail(o, PNST_IO, result);
    result = o->native->read(o->fd, data, bytes);
    if (result != (int32_t)bytes) return fail(o, PNST_IO, result);
    if (off == 0 && bytes >= PNST_REL31_HEADER_PREFIX && o->header_bound &&
        !equal(data, o->header, PNST_REL31_HEADER_PREFIX)) return fail(o, PNST_IDENTITY, -1);
    if (finish(o)) return -1;
    increment(&o->reads); return 0;
}
static int32_t write_at(void *opaque, uint32_t off, const void *data, uint32_t bytes) {
    struct pnst_rel31_owner *o = begin(opaque); int32_t result;
    if (!o) return -1;
    if (!allowed(opaque, off, data, bytes) || off < PNST_SECTOR_BYTES || !o->header_bound)
        return fail(o, PNST_INVALID, -1); /* Immutable header is never writable. */
    result = o->native->seek(o->fd, (int32_t)off, 0);
    if (result != (int32_t)off) return fail(o, PNST_IO, result);
    result = o->native->write(o->fd, data, bytes);
    if (result != (int32_t)bytes) return fail(o, PNST_IO, result);
    if (finish(o)) return -1;
    increment(&o->writes); return 0;
}
static int32_t size_of(void *opaque, uint32_t *bytes) {
    struct pnst_rel31_binding *b = opaque;
    struct pnst_rel31_owner *o = begin(opaque); int32_t result;
    if (!o) return -1;
    if (!separate(bytes, sizeof(*bytes), o, sizeof(*o)) ||
        !separate(bytes, sizeof(*bytes), b, sizeof(*b))) return fail(o, PNST_INVALID, -1);
    result = o->native->seek(o->fd, 0, 2);
    if (result < 0) return fail(o, PNST_IO, result);
    if (o->size_known && (uint32_t)result != o->file_bytes) return fail(o, PNST_CAPACITY, result);
    if (finish(o)) return -1;
    o->file_bytes = (uint32_t)result; o->size_known = 1; *bytes = (uint32_t)result;
    return 0;
}
static int32_t sync_file(void *opaque) {
    struct pnst_rel31_owner *o = begin(opaque); int32_t result;
    uint8_t header[PNST_SECTOR_BYTES]; struct pnst_identity identity;
    if (!o) return -1;
    if (!o->header_bound || !o->size_known) return fail(o, PNST_STATE, -1);
    result = o->commit(o->commit_owner, &o->fd);
    if (result || o->fd < 0) return fail(o, PNST_IO, result);
    if (o->lease(o->lease_owner, o->epoch)) return fail(o, PNST_STATE, -1);
    result = o->native->seek(o->fd, 0, 2);
    if (result < 0 || (uint32_t)result != o->file_bytes) return fail(o, PNST_CAPACITY, result);
    result = o->native->seek(o->fd, 0, 0);
    if (result) return fail(o, PNST_IO, result);
    result = o->native->read(o->fd, header, sizeof(header));
    if (result != (int32_t)sizeof(header)) return fail(o, PNST_IO, result);
    if (pnst_validate_header(header, sizeof(header), o->file_bytes, NULL, 0, &identity) ||
        !equal(header, o->header, PNST_REL31_HEADER_PREFIX))
        return fail(o, PNST_IDENTITY, -1);
    if (finish(o)) return -1;
    increment(&o->syncs); return 0;
}
static const struct pnst_io io = {read_at, write_at, sync_file, size_of, NULL};
const struct pnst_io *pnst_rel31_io(void) { return &io; }
uint32_t pnst_rel31_owner_bytes(void) { return (uint32_t)sizeof(struct pnst_rel31_owner); }
void pnst_rel31_revoke(struct pnst_rel31_owner *o) {
    if (o) { o->active = 0; o->busy = 0; }
}

int32_t pnst_rel31_configure(struct pnst_rel31_owner *o,
    const struct pnst_rel31_native *native, int32_t fd, uint32_t epoch,
    pnst_rel31_lease_fn lease, void *lease_owner,
    pnst_rel31_commit_fn commit, void *commit_owner, uint32_t durability) {
    if (!o || !native || !native->seek || !native->read || !native->write ||
        fd < 0 || !epoch || !lease || !commit ||
        (durability != PNST_REL31_PROVEN_FLUSH_AND_LOWER &&
         durability != PNST_REL31_CLOSE_REBUILD_AND_LOWER)) return PNST_INVALID;
    if (!separate(native, sizeof(*native), o, sizeof(*o))) return PNST_INVALID;
    if (o->active || o->busy || (o->epoch && epoch <= o->epoch)) return PNST_STATE;
    if (lease(lease_owner, epoch)) return PNST_STATE;
    zero(o, sizeof(*o)); o->native = native; o->fd = fd; o->epoch = epoch;
    o->lease = lease; o->lease_owner = lease_owner;
    o->commit = commit; o->commit_owner = commit_owner; o->durability = durability;
    o->active = 1; return PNST_OK;
}
int32_t pnst_rel31_bind(struct pnst_rel31_binding *b, struct pnst_rel31_owner *o, uint32_t epoch) {
    if (!b || !o || !epoch || b->owner ||
        !separate(b, sizeof(*b), o, sizeof(*o))) return PNST_INVALID;
    if (!o->active || o->busy || epoch != o->epoch || o->lease(o->lease_owner, epoch))
        return PNST_STATE;
    b->owner = o; b->epoch = epoch; return PNST_OK;
}
int32_t pnst_rel31_open_context(struct pnst_context *context, struct pnst_rel31_binding *b,
                              const uint8_t expected_uuid[16], uint32_t expected_sectors) {
    uint32_t size; struct pnst_identity identity; int32_t result;
    if (!context || !b || !b->owner) return PNST_INVALID;
    /* Do not revoke a newer session when an old immutable binding is used. */
    if (!b->owner->active || b->owner->busy || b->epoch != b->owner->epoch)
        return PNST_STATE;
    context->state = PNST_FAULT; context->busy = 0;
    if (io.size(b, &size)) return PNST_IO;
    if (size < PNST_DATA_OFFSET + PNST_SECTOR_BYTES) {
        pnst_rel31_revoke(b->owner); return PNST_CAPACITY;
    }
    if (io.read_at(b, 0, context->scratch, PNST_SECTOR_BYTES)) return PNST_IO;
    result = pnst_validate_header(context->scratch, PNST_SECTOR_BYTES, size,
                                  expected_uuid, expected_sectors, &identity);
    if (result) { pnst_rel31_revoke(b->owner); return result; }
    copy(b->owner->header, context->scratch, PNST_REL31_HEADER_PREFIX);
    b->owner->header_bound = 1;
    result = pnst_open_strict(context, &io, b, identity.uuid, identity.sectors);
    if (result) pnst_rel31_revoke(b->owner);
    return result;
}
static int32_t pinned_seek(int32_t fd, int32_t offset, uint32_t whence) {
    typedef int32_t (*original_fn)(int32_t, int32_t, int16_t);
    if (whence > 2) return -1;
    return ((original_fn)(uintptr_t)PNSC_REL31_SEEK)(fd, offset, (int16_t)whence);
}
static int32_t pinned_read(int32_t fd, void *data, uint32_t bytes) {
    typedef int32_t (*original_fn)(int32_t, void *, int32_t);
    if (!bytes || bytes > PNST_MAX_PAYLOAD_BYTES) return -1;
    return ((original_fn)(uintptr_t)PNSC_REL31_READ)(fd, data, (int32_t)bytes);
}
static int32_t pinned_write(int32_t fd, const void *data, uint32_t bytes) {
    typedef int32_t (*original_fn)(int32_t, const void *, int32_t);
    if (!bytes || bytes > PNST_MAX_PAYLOAD_BYTES) return -1;
    return ((original_fn)(uintptr_t)PNSC_REL31_WRITE)(fd, data, (int32_t)bytes);
}
const struct pnst_rel31_native *pnst_rel31_pinned_native(void) {
    static const struct pnst_rel31_native native = {pinned_seek, pinned_read, pinned_write};
    return &native;
}
