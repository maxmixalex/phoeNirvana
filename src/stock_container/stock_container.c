#include "stock_container.h"

static void copy_bytes(void *out, const void *in, uint32_t n)
{
    uint8_t *d = out;
    const uint8_t *s = in;
    while (n--) *d++ = *s++;
}
static uint32_t get32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static int equal(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    while (n--) if (*a++ != *b++) return 0;
    return 1;
}
static int nonzero_uuid(const uint8_t *p)
{
    uint32_t n, value = 0;
    for (n = 0; n < 16; n++) value |= p[n];
    return value != 0;
}
static uint32_t header_crc(const uint8_t *p)
{
    uint32_t c = 0xffffffffu, i, j;
    for (i = 0; i < PNSC_HEADER_BYTES; i++) {
        c ^= i >= 56 && i < 60 ? 0 : p[i];
        for (j = 0; j < 8; j++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
    }
    return ~c;
}
static int outside(uintptr_t p, uintptr_t n, uintptr_t lo, uintptr_t hi)
{
    return p <= UINTPTR_MAX - n && (p + n <= lo || p >= hi);
}
static int32_t fail(struct pnsc_context *c, int32_t code)
{
    c->state = PNSC_FAULT;
    return code;
}
static int32_t lease(struct pnsc_context *c)
{
    return c->api->lease_valid(c->owner, c->epoch) ? fail(c, PNSC_EPOCH) : PNSC_OK;
}
static int32_t close_current(struct pnsc_context *c)
{
    int32_t fd = c->fd, r;
    if (lease(c)) return PNSC_EPOCH;
    c->fd = -1; /* A failed close is not retried through an uncertain handle. */
    r = c->api->close(fd);
    if (lease(c)) return PNSC_EPOCH;
    return r ? PNSC_IO : PNSC_OK;
}
static int32_t check_header(struct pnsc_context *c, const uint8_t h[64])
{
    static const uint8_t magic[8] = {'P','N','S','C','D','S','K','2'};
    if (!equal(h, magic, 8) || get32(h+8) != PNSC_FORMAT_VERSION ||
        get32(h+12) != PNSC_HEADER_BYTES || get32(h+16) != PNSC_DATA_OFFSET ||
        get32(h+20) != PNVB_SECTOR_BYTES || get32(h+24) != c->identity.sectors ||
        get32(h+28) != c->identity.generation || !equal(h+32,c->identity.uuid,16) ||
        get32(h+48) || get32(h+52) || get32(h+60) || get32(h+56) != header_crc(h))
        return PNSC_IDENTITY;
    return PNSC_OK;
}
static int32_t open_exact(struct pnsc_context *c)
{
    uint8_t h[PNSC_HEADER_BYTES];
    int32_t result, size, fd;
    uint32_t total = PNSC_DATA_OFFSET + c->identity.sectors * PNVB_SECTOR_BYTES;
    if (lease(c)) return PNSC_EPOCH;
    fd = c->api->open(0, c->path, 2, 0x100); /* Never create or truncate. */
    if (fd >= 0) c->fd = fd;
    if (lease(c)) return PNSC_EPOCH;
    if (fd < 0) return PNSC_IO;
    size = c->api->seek(fd, 0, 2);
    if (lease(c)) return PNSC_EPOCH;
    result = size >= 0 && (uint32_t)size == total ? PNSC_OK : PNSC_IDENTITY;
    if (!result) {
        size = c->api->seek(fd, 0, 0);
        if (lease(c)) return PNSC_EPOCH;
        if (size != 0) result = PNSC_IO;
    }
    if (!result) {
        size = c->api->read(fd, h, PNSC_HEADER_BYTES);
        if (lease(c)) return PNSC_EPOCH;
        result = size == (int32_t)PNSC_HEADER_BYTES ? check_header(c,h) : PNSC_IO;
    }
    if (result) {
        int32_t closed = close_current(c);
        if (closed) return closed;
    }
    return result;
}

int32_t pnsc_init(struct pnsc_context *c, const struct pnsc_api *api, void *owner,
                 const char *path, const struct pnsc_identity *id, uint32_t epoch,
                 uintptr_t lo, uintptr_t hi)
{
    uint32_t n;
    int32_t result;
    if (!c) return PNSC_INVALID;
    if (c->busy || (c->state != PNSC_EMPTY && c->state != PNSC_CLOSED)) return PNSC_STATE;
    c->state = PNSC_FAULT;
    c->fd = -1;
    if (!api || !owner || !path || !id || !epoch || !api->open || !api->read ||
        !api->write || !api->seek || !api->close || !api->barrier || !api->lease_valid ||
        !id->generation || !nonzero_uuid(id->uuid) || !id->sectors ||
        id->sectors > (0x7fffffffu-PNSC_DATA_OFFSET)/PNVB_SECTOR_BYTES ||
        lo >= hi || hi-lo < PNSC_BUFFER_BYTES ||
        !outside((uintptr_t)c,sizeof(*c),lo,hi) ||
        !outside((uintptr_t)api,sizeof(*api),lo,hi)) return PNSC_INVALID;
    for (n = 0; n < PNSC_PATH_BYTES && path[n]; n++) {}
    if (!n || n == PNSC_PATH_BYTES) return PNSC_INVALID;
    copy_bytes(c->path,path,n+1);
    copy_bytes(&c->identity,id,sizeof(*id));
    c->api=api; c->owner=owner; c->epoch=epoch; c->buffer_lo=lo; c->buffer_hi=hi;
    c->writes=0; c->flushed_writes=0; c->busy=1;
    result=open_exact(c);
    c->busy=0;
    if (result) return fail(c,result);
    c->state=PNSC_OPEN;
    return PNSC_OK;
}
int32_t pnsc_bind(struct pnsc_binding *b, struct pnsc_context *c, uint32_t epoch)
{
    if (!b) return PNSC_INVALID;
    b->context=0; b->epoch=0;
    if (!c || c->state!=PNSC_OPEN || c->busy || c->epoch!=epoch || lease(c)) return PNSC_STATE;
    b->context=c; b->epoch=epoch;
    return PNSC_OK;
}
int32_t pnsc_transfer(void *opaque, uint32_t op, uint32_t lba, void *buf, uint32_t count)
{
    struct pnsc_binding *b=opaque;
    struct pnsc_context *c;
    uint32_t bytes, offset;
    uintptr_t address=(uintptr_t)buf;
    int32_t result;
    if (!b || !b->context) return PNSC_STATE;
    c=b->context;
    if (b->epoch!=c->epoch) return PNSC_EPOCH;
    if (c->state!=PNSC_OPEN || c->busy || c->fd<0) return PNSC_STATE;
    if (lease(c)) return PNSC_EPOCH;
    if (op==PNVB_SYNC || op==PNVB_STATUS) {
        if (lba || buf || count) return PNSC_INVALID;
        if (op==PNVB_STATUS) return PNSC_OK;
        c->busy=1;
        result=close_current(c);
        if (!result) {
            result=c->api->barrier(c->owner);
            if (lease(c)) result=PNSC_EPOCH;
            else if (result) result=PNSC_IO;
        }
        if (!result) result=open_exact(c);
        if (!result) c->flushed_writes=c->writes;
    } else {
        if ((op!=PNVB_READ && op!=PNVB_WRITE) || !buf || !count ||
            count>PNVB_MAX_TRANSFER_SECTORS || lba>=c->identity.sectors ||
            count>c->identity.sectors-lba) return PNSC_INVALID;
        bytes=count*PNVB_SECTOR_BYTES;
        if (address<c->buffer_lo || address>=c->buffer_hi || bytes>c->buffer_hi-address ||
            !outside((uintptr_t)b,sizeof(*b),address,address+bytes)) return PNSC_INVALID;
        if (op==PNVB_WRITE && c->writes==0xffffffffu) return PNSC_STATE;
        offset=PNSC_DATA_OFFSET+lba*PNVB_SECTOR_BYTES;
        c->busy=1;
        result=c->api->seek(c->fd,(int32_t)offset,0);
        if (lease(c)) result=PNSC_EPOCH;
        else if (result<0 || (uint32_t)result!=offset) result=PNSC_IO;
        else {
            if (op==PNVB_WRITE) copy_bytes(c->bounce,buf,bytes);
            result=op==PNVB_READ ? c->api->read(c->fd,c->bounce,bytes) : c->api->write(c->fd,c->bounce,bytes);
            if (lease(c)) result=PNSC_EPOCH;
            else if (result!=(int32_t)bytes) result=PNSC_IO;
            else {
                if (op==PNVB_READ) copy_bytes(buf,c->bounce,bytes);
                else c->writes++;
                result=PNSC_OK;
            }
        }
    }
    c->busy=0;
    return result ? fail(c,result) : PNSC_OK;
}
int32_t pnsc_shutdown(struct pnsc_context *c,uint32_t epoch)
{
    int32_t result;
    if (!c || c->epoch!=epoch) return PNSC_EPOCH;
    if (c->state!=PNSC_OPEN || c->busy || c->fd<0) return PNSC_STATE;
    if (lease(c)) return PNSC_EPOCH;
    c->busy=1;
    result=close_current(c);
    if (!result) {
        result=c->api->barrier(c->owner);
        if (lease(c)) result=PNSC_EPOCH;
        else if (result) result=PNSC_IO;
    }
    c->busy=0;
    if (result) return fail(c,result);
    c->flushed_writes=c->writes; c->epoch=0; c->state=PNSC_CLOSED;
    return PNSC_OK;
}
uint32_t pnsc_context_bytes(void) { return sizeof(struct pnsc_context); }
uint32_t pnsc_binding_bytes(void) { return sizeof(struct pnsc_binding); }

int32_t pnsc_rel_lease(void *opaque,uint32_t epoch)
{
    struct pnsc_rel_owner *o=opaque;
    return o && o->active && !o->phase && epoch && o->epoch==epoch ? PNSC_OK : PNSC_EPOCH;
}
int32_t pnsc_rel_barrier(void *opaque)
{
    struct pnsc_rel_owner *o=opaque;
    void *vbf;
    if (!o) return PNSC_INVALID;
    if (!o->active || !o->epoch || o->phase || !o->rel_unmount || !o->rel_mount ||
        !o->vbf_unmount || !o->vbf_mount || !o->lower_sync || !o->fml || !o->vbf_slot ||
        !*o->vbf_slot || !o->adapter) {
        o->active=0;
        return PNSC_INVALID;
    }
    /* Revoke ordinary file-call leases throughout the transition, including
     * its first callback. The enclosing owner still serializes all calls. */
    o->phase=1;
    if (o->rel_unmount(0)) goto failed;
    o->phase=2;
    if (o->vbf_unmount(*o->vbf_slot)) goto failed;
    *o->vbf_slot=0; o->phase=3;
    if (o->lower_sync(o->adapter)) goto failed;
    o->phase=4;
    vbf=o->vbf_mount(o->fml);
    if (!vbf) goto failed;
    *o->vbf_slot=vbf; o->phase=5;
    if (o->rel_mount(0,0)) goto failed;
    o->phase=0;
    return PNSC_OK;
failed:
    o->active=0;
    return PNSC_IO;
}
