#include "resident_format3.h"
#if defined(PNR_PHYSICAL31)
#include "resident_physical31.h"
#endif

const uint32_t pnr3_layout[6] = {sizeof(struct pnr3_service),
    offsetof(struct pnr3_service,transaction),offsetof(struct pnst_context,last_txid),
    offsetof(struct pnst_context,generation),offsetof(struct pnr3_service,state),
    offsetof(struct pnr3_service,last_core_error)};

static void copy(void *to,const void *from,uint32_t n) {
    uint8_t *d=to; const uint8_t *s=from; while(n--) *d++=*s++;
}
static int equal(const void *left,const void *right,uint32_t n) {
    const uint8_t *a=left,*b=right; while(n--) if(*a++!=*b++) return 0; return 1;
}
static int uuid_valid(const uint8_t *uuid) {
    unsigned any=0; for(unsigned i=0;i<16;++i) any|=uuid[i]; return any!=0;
}
int32_t pnr3_result(int32_t r) {
    if(r==PNST_OK || r==PNST_ALREADY_COMMITTED) return PNSC_OK;
    if(r==PNST_IDENTITY || r==PNST_CAPACITY) return PNSC_IDENTITY;
    if(r==PNST_STATE) return PNSC_STATE;
    if(r==PNST_INVALID || r==PNST_STALE_TXID || r==PNST_CONFLICT) return PNSC_INVALID;
    return PNSC_IO;
}
uint32_t pnr3_service_bytes(void) { return (uint32_t)sizeof(struct pnr3_service); }
void pnr3_revoke(struct pnr3_service *s) {
    if(!s) return;
    pnst_rel31_revoke(&s->file); pnst_rel31_cycle_revoke(&s->cycle);
#if defined(PNR_PHYSICAL31)
    pnst_rel31_flush_revoke(&s->flush);
#endif
    s->state=PNR3_FAULT; s->busy=0;
}
static int32_t failed(struct pnr3_service *s,int32_t r) {
    int32_t mapped=s->lease_failed?PNSC_EPOCH:pnr3_result(r);
    s->last_core_error=r; pnr3_revoke(s); return mapped;
}
static int32_t lease(void *opaque,uint32_t epoch) {
    struct pnr3_service *s=opaque;
    if(!s || !s->busy || !epoch || epoch!=s->epoch ||
       (s->state!=PNR3_OPENING && s->state!=PNR3_READY && s->state!=PNR3_CLOSING)) return -1;
    if(s->external_lease(s->external_owner,epoch)) { s->lease_failed=1; return -1; }
    return 0;
}
static int32_t initialize(struct pnr3_service *s,const struct pnr3_config *cfg,
    pnst_rel31_lease_fn external,void *external_owner,int32_t (*lower_sync)(void *),void *lower_owner,
    const struct pnst_rel31_native *native,const struct pnst_rel31_lifecycle *lifecycle) {
    uintptr_t low,high; int32_t r;
    if(!s || !cfg || !external || !lower_sync || !native || !lifecycle ||
       !cfg->path || !cfg->epoch || !uuid_valid(cfg->uuid) || !pnst_required_bytes(cfg->sectors))
        return PNSC_INVALID;
    if(s->state!=PNR3_EMPTY || s->busy || s->epoch) return PNSC_STATE;
    low=cfg->payload; high=low+PNST_MAX_PAYLOAD_BYTES;
    if(!low || (low&3u) || low>UINTPTR_MAX-PNST_MAX_PAYLOAD_BYTES ||
       !(high<=(uintptr_t)s || low>=(uintptr_t)s+sizeof(*s))) return PNSC_INVALID;
    s->state=PNR3_OPENING; s->busy=1; s->file.fd=-1;
    s->external_lease=external; s->external_owner=external_owner;
    s->payload=low; s->epoch=cfg->epoch; s->sectors=cfg->sectors; copy(s->uuid,cfg->uuid,16);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    r=pnst_rel31_cycle_configure(&s->cycle,lifecycle,cfg->path,s->epoch,lease,s,lower_sync,lower_owner);
    if(r) return failed(s,r);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    s->file.fd=lifecycle->open_existing(s->cycle.path);
    if(s->file.fd<0) return failed(s,PNST_IO);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
#if defined(PNR_PHYSICAL31)
    r=pnst_rel31_flush_configure(&s->flush,pnr_physical31_flush_file,s->epoch,
                                 lease,s,lower_sync,lower_owner);
    if(!r) r=pnst_rel31_configure(&s->file,native,s->file.fd,s->epoch,lease,s,
                                  pnst_rel31_flush_commit,&s->flush,PNST_REL31_PROVEN_FLUSH_AND_LOWER);
#else
    r=pnst_rel31_configure(&s->file,native,s->file.fd,s->epoch,lease,s,
                           pnst_rel31_cycle_commit,&s->cycle,PNST_REL31_CLOSE_REBUILD_AND_LOWER);
#endif
    if(!r) r=pnst_rel31_bind(&s->binding,&s->file,s->epoch);
    if(!r) r=pnst_rel31_open_context(&s->transaction,&s->binding,s->uuid,s->sectors);
    if(r) return failed(s,r);
    s->state=PNR3_READY; s->busy=0; return PNSC_OK;
}
/* Original REL can forward an aligned file buffer directly to lower I/O.
 * Marshal shared gateway bytes through private resident storage. This is one
 * serialized capsule's fixed sector buffer, distinct from the lower bounce;
 * metadata I/O must not overwrite a still-live transaction payload. */
static uint8_t native_bounce[PNST_SECTOR_BYTES] __attribute__((aligned(16)));
static int32_t native_seek(int32_t fd,int32_t offset,uint32_t origin) {
    return pnst_rel31_pinned_native()->seek(fd,offset,origin);
}
static int32_t native_read(int32_t fd,void *data,uint32_t bytes) {
    uint8_t *p=data; uint32_t done=0;
    if(!p || !bytes || bytes>PNST_MAX_PAYLOAD_BYTES) return -1;
    while(done<bytes) {
        uint32_t n=bytes-done; if(n>sizeof(native_bounce)) n=sizeof(native_bounce);
        if(pnst_rel31_pinned_native()->read(fd,native_bounce,n)!=(int32_t)n) return -1;
        copy(p+done,native_bounce,n); done+=n;
    }
    return (int32_t)bytes;
}
static int32_t native_write(int32_t fd,const void *data,uint32_t bytes) {
    const uint8_t *p=data; uint32_t done=0;
    if(!p || !bytes || bytes>PNST_MAX_PAYLOAD_BYTES) return -1;
    while(done<bytes) {
        uint32_t n=bytes-done; if(n>sizeof(native_bounce)) n=sizeof(native_bounce);
        copy(native_bounce,p+done,n);
        if(pnst_rel31_pinned_native()->write(fd,native_bounce,n)!=(int32_t)n) return -1;
        done+=n;
    }
    return (int32_t)bytes;
}
static const struct pnst_rel31_native resident_native={native_seek,native_read,native_write};
int32_t pnr3_init(struct pnr3_service *s,const struct pnr3_config *cfg,
                 pnst_rel31_lease_fn external,void *external_owner,
                 int32_t (*lower_sync)(void *),void *lower_owner) {
    return initialize(s,cfg,external,external_owner,lower_sync,lower_owner,
                      &resident_native,pnst_rel31_pinned_lifecycle());
}
#ifdef PN_RESIDENT_FORMAT3_TEST
int32_t pnr3_test_init(struct pnr3_service *s,const struct pnr3_config *cfg,
    pnst_rel31_lease_fn external,void *external_owner,int32_t (*lower_sync)(void *),void *lower_owner,
    const struct pnst_rel31_native *native,const struct pnst_rel31_lifecycle *lifecycle) {
    return initialize(s,cfg,external,external_owner,lower_sync,lower_owner,native,lifecycle);
}
#endif
static int32_t enter(struct pnr3_service *s) {
    if(!s || s->state!=PNR3_READY || s->busy) return PNSC_STATE;
    s->busy=1;
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    if(s->transaction.sectors!=s->sectors || !equal(s->transaction.uuid,s->uuid,16) ||
       s->transaction.file_bytes!=pnst_required_bytes(s->sectors)) return failed(s,PNST_IDENTITY);
    return PNSC_OK;
}
static int32_t finish(struct pnr3_service *s,int32_t result) {
    if(result<0) return failed(s,result);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    s->busy=0; s->last_core_error=0; return pnr3_result(result);
}
static int transfer_valid(const struct pnr3_service *s,uint32_t lba,const void *data,uint32_t count) {
    return data && (uintptr_t)data==s->payload && count && count<=4 &&
           lba<s->sectors && count<=s->sectors-lba;
}
int32_t pnr3_read(struct pnr3_service *s,uint32_t lba,void *data,uint32_t count) {
    int32_t r;
    if(!s) return PNSC_INVALID;
    if(!transfer_valid(s,lba,data,count)) return PNSC_INVALID;
    r=enter(s); if(r) return r;
    return finish(s,pnst_read(&s->transaction,lba,data,count));
}
int32_t pnr3_write(struct pnr3_service *s,uint32_t lba,const void *data,uint32_t count) {
    int32_t r;
    if(!s) return PNSC_INVALID;
    if(!transfer_valid(s,lba,data,count)) return PNSC_INVALID;
    r=enter(s); if(r) return r;
    /* The durable journal recovered by open is the only transaction counter.
     * No request sequence, epoch, external file or volatile high-water mark. */
    if(s->transaction.last_txid==UINT64_MAX || s->transaction.generation==UINT32_MAX)
        return failed(s,PNST_STATE);
    /* No transaction ID has been allocated yet. A byte-identical block write
     * needs no new journal generation: strict open and every completed write
     * have already made these logical bytes durable. Compare through the
     * ordinary identity/lease-checked reader, one sector at a time, using the
     * capsule's existing private bounce buffer. The shared input remains
     * untouched. Keep a real sync even when no bytes change; read, lease and
     * barrier failures still revoke the service. Differing bytes take the
     * complete original journal/payload/replay sequence below. */
    for(uint32_t i=0;i<count;++i) {
        r=pnst_read(&s->transaction,lba+i,native_bounce,1);
        if(r) return failed(s,r);
        if(!equal(native_bounce,(const uint8_t *)data+i*PNST_SECTOR_BYTES,
                  PNST_SECTOR_BYTES))
            return finish(s,pnst_write(&s->transaction,s->transaction.last_txid+1,lba,data,count));
    }
    return finish(s,pnst_sync(&s->transaction));
}
int32_t pnr3_sync(struct pnr3_service *s) {
    int32_t r=enter(s); if(r) return r;
    return finish(s,pnst_sync(&s->transaction));
}
int32_t pnr3_close(struct pnr3_service *s) {
    int32_t fd,r=enter(s); if(r) return r;
    s->state=PNR3_CLOSING;
    r=pnst_close(&s->transaction); if(r) return failed(s,r);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    fd=s->file.fd; s->file.fd=-1;
    r=s->cycle.native->close(fd); if(r) return failed(s,PNST_IO);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    r=s->cycle.native->unmount(); if(r) return failed(s,PNST_IO);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    r=s->cycle.lower_sync(s->cycle.lower_owner); if(r) return failed(s,PNST_IO);
    if(lease(s,s->epoch)) return failed(s,PNST_STATE);
    pnst_rel31_revoke(&s->file); pnst_rel31_cycle_revoke(&s->cycle);
#if defined(PNR_PHYSICAL31)
    pnst_rel31_flush_revoke(&s->flush);
#endif
    s->busy=0; s->state=PNR3_CLOSED; return PNSC_OK;
}
