#include "resident_init31_platform.h"
#include "resident31.h"
#include "rel31_file_service.h"
#if defined(PN_RESIDENT_NEST)
#if !defined(PN_RESIDENT_FORMAT3)
#error PN_RESIDENT_NEST_requires_format3
#endif
#include "../nest/pn_nest_rel31.h"
#include "../nest/pn_nest_stock31.h"
struct pnr_nest_authority pnr_nest_authority;
static struct pnnest_rel31 pnr_nest_source;
static struct pnns_context pnr_nest_destination;
const uint32_t pnr_nest_layout[5]={sizeof(struct pnr_nest_authority),
 sizeof(struct pnnest_rel31),sizeof(struct pnns_context),
 sizeof(struct pnnest_rel31_request),sizeof(struct pnns_request)};
#endif
#if defined(PNR_PHYSICAL31)
#if !defined(PN_RESIDENT_FORMAT3)
#error PNR_PHYSICAL31_requires_format3
#endif
#include "resident_physical31.h"
#endif

#define BLOCK_MAGIC 0x314b4c42u
#define ALIGN 16u
struct block { uint32_t magic, size, used, previous; };
struct lock { uintptr_t key; uint32_t count, capacity; };
enum lifecycle { PNR_COLD=0, PNR_INITIALIZING, PNR_LIVE, PNR_CLOSED, PNR_FAILED };
static uint32_t lifecycle;
static uint8_t heap[PNR_HEAP_BYTES] __attribute__((aligned(16)));
static struct lock locks[PNR_LOCKS];
#if defined(PN_RESIDENT_FORMAT3)
struct pnr3_service pnr_format3;
#else
static struct pnsc_api file_api;
static struct pnsc_rel31_owner owner;
static struct pnsc_binding binding;
#endif
#if !defined(PNR_PHYSICAL31)
static uint8_t disk[128] __attribute__((aligned(4)));
static uint8_t driver[256] __attribute__((aligned(4)));
static uint8_t private_disk[128] __attribute__((aligned(4)));
#endif
struct pnr_stats pnr_stats;
#if !defined(PN_RESIDENT_FORMAT3)
struct pnsc_context pnr_container;
#endif
uint8_t pnr_lower_buffer[PNSC_BUFFER_BYTES] __attribute__((aligned(16)));
static void copy(void *to, const void *from, uint32_t n)
{ uint8_t *d=to; const uint8_t *s=from; while(n--) *d++=*s++; }
static void zero(void *to, uint32_t n)
{ uint8_t *d=to; while(n--) *d++=0; }
static int range(uintptr_t p, uint32_t n, uintptr_t lo, uintptr_t hi)
{ return p>=lo && p<=hi && n<=hi-p; }
static int configuration_valid(void)
{
    uintptr_t request=pnr_configuration.request_ptr;
    uintptr_t payload=pnr_configuration.payload_ptr;
    return pnr_configuration.magic==PNR_MAGIC &&
        pnr_configuration.version==PNR_VERSION && pnr_configuration.epoch &&
        pnr_configuration.shared_lo==PNR_SHARED_LO &&
        pnr_configuration.shared_hi==PNR_SHARED_HI &&
        pnr_configuration.outer_sectors &&
        !(request&3) && !(payload&3) &&
        range(request,sizeof(struct pnr_request),PNR_SHARED_LO,PNR_SHARED_HI) &&
        range(payload,PNSC_BUFFER_BYTES,PNR_SHARED_LO,PNR_SHARED_HI) &&
        (request+sizeof(struct pnr_request)<=payload ||
         payload+PNSC_BUFFER_BYTES<=request);
}
static int32_t fault(uint32_t code)
{
    if (!pnr_stats.fault) pnr_stats.fault=code;
    lifecycle=PNR_FAILED; pnr_stats.initialized=0;
#if defined(PN_RESIDENT_FORMAT3)
    pnr3_revoke(&pnr_format3);
#else
    owner.active=0;
#endif
    return PNSC_IO;
}
static struct block *at(uint32_t offset) { return (void *)(heap+offset); }
static int valid(uint32_t offset)
{
    struct block *b;
    if (offset>PNR_HEAP_BYTES-sizeof(struct block) || (offset&(ALIGN-1))) return 0;
    b=at(offset);
    return b->magic==BLOCK_MAGIC && b->size>=ALIGN && !(b->size&(ALIGN-1)) &&
        b->size<=PNR_HEAP_BYTES-offset-sizeof(*b) && b->used<=1;
}
/* Validate every header and accounting value before metadata mutation.
 * An interior payload containing a forged header is not an allocation. */
static int heap_chain(uint32_t target)
{
    uint32_t offset=0, previous=UINT32_MAX, blocks=0, live=0;
    int found=target==UINT32_MAX;
    while(offset<PNR_HEAP_BYTES) {
        struct block *b;
        if(!valid(offset)) return 0;
        b=at(offset);
        if(b->previous!=previous) return 0;
        if(offset==target) found=1;
        blocks++; if(b->used) live+=b->size;
        previous=offset; offset+=sizeof(*b)+b->size;
    }
    return offset==PNR_HEAP_BYTES && found &&
        blocks==pnr_stats.heap_blocks && live==pnr_stats.heap_live;
}
int pnr_runtime_consistent(void)
{
    uint32_t live=0;
    if(pnr_stats.fault || !heap_chain(UINT32_MAX)) return 0;
    for(uint32_t i=0;i<PNR_LOCKS;i++) {
        const struct lock *l=&locks[i];
        if(l->key) {
            if(!l->capacity || l->capacity>PNR_SEMAPHORE_MAX || l->count>l->capacity) return 0;
            live++;
        } else if(l->count || l->capacity) return 0;
    }
    return live==pnr_stats.locks_live;
}
int32_t pnr_runtime_reset(void)
{
    struct block *b;
    if (lifecycle!=PNR_COLD || pnr_stats.mounted || pnr_stats.busy ||
        pnr_stats.initialized || pnr_stats.heap_live || pnr_stats.locks_live)
        return PNSC_STATE;
    zero(&pnr_stats,sizeof(pnr_stats)); zero(locks,sizeof(locks));
#if defined(PN_RESIDENT_FORMAT3)
    zero(&pnr_format3,sizeof(pnr_format3));
#else
    zero(&pnr_container,sizeof(pnr_container)); zero(&binding,sizeof(binding));
    zero(&owner,sizeof(owner));
#endif
    b=at(0); b->magic=BLOCK_MAGIC; b->size=sizeof(heap)-sizeof(*b);
    b->used=0; b->previous=UINT32_MAX;
    pnr_stats.heap_blocks=pnr_stats.heap_blocks_peak=1;
    return 0;
}
void *pnr_allocate(uint32_t bytes)
{
    uint32_t offset=0, previous=UINT32_MAX;
    pnr_stats.allocation_calls++;
    if (!bytes || bytes>PNR_HEAP_BYTES-sizeof(struct block) || pnr_stats.fault) goto exhausted;
    if(!heap_chain(UINT32_MAX)) { fault(PNR_HEAP_CORRUPT); return 0; }
    bytes=(bytes+ALIGN-1)&~(ALIGN-1);
    while(offset<PNR_HEAP_BYTES) {
        struct block *b;
        if (!valid(offset) || at(offset)->previous!=previous) { fault(PNR_HEAP_CORRUPT); return 0; }
        b=at(offset);
        if (!b->used && b->size>=bytes) {
            if (b->size>=bytes+sizeof(*b)+ALIGN) {
                uint32_t next=offset+sizeof(*b)+bytes;
                uint32_t after=offset+sizeof(*b)+b->size;
                struct block *split=at(next);
                split->magic=BLOCK_MAGIC; split->size=b->size-bytes-sizeof(*b);
                split->used=0; split->previous=offset;
                if (after<PNR_HEAP_BYTES) {
                    if (!valid(after)) { fault(PNR_HEAP_CORRUPT); return 0; }
                    at(after)->previous=next;
                }
                b->size=bytes;
                if (++pnr_stats.heap_blocks>pnr_stats.heap_blocks_peak)
                    pnr_stats.heap_blocks_peak=pnr_stats.heap_blocks;
            }
            b->used=1; pnr_stats.heap_live+=b->size;
            if (pnr_stats.heap_live>pnr_stats.heap_peak) pnr_stats.heap_peak=pnr_stats.heap_live;
            return (uint8_t *)b+sizeof(*b);
        }
        previous=offset; offset+=sizeof(*b)+b->size;
    }
exhausted:
    pnr_stats.allocation_failures++; return 0;
}
void pnr_free(void *ptr)
{
    uintptr_t p=(uintptr_t)ptr;
    uint32_t offset, after, previous;
    struct block *b;
    if (!ptr) return;
    if (!range(p,1,(uintptr_t)heap+sizeof(*b),(uintptr_t)heap+sizeof(heap))) goto corrupt;
    offset=(uint32_t)(p-(uintptr_t)heap-sizeof(*b));
    if (!heap_chain(offset)) goto corrupt;
    b=at(offset); if (!b->used || b->size>pnr_stats.heap_live) goto corrupt;
    after=offset+sizeof(*b)+b->size; previous=b->previous;
    if (after<PNR_HEAP_BYTES && (!valid(after) || at(after)->previous!=offset)) goto corrupt;
    if (previous!=UINT32_MAX && (!valid(previous) || previous+sizeof(*b)+at(previous)->size!=offset)) goto corrupt;
    pnr_stats.heap_live-=b->size; b->used=0;
    if (after<PNR_HEAP_BYTES && !at(after)->used) {
        b->size+=sizeof(*b)+at(after)->size; at(after)->magic=0;
        after=offset+sizeof(*b)+b->size;
        if (after<PNR_HEAP_BYTES) at(after)->previous=offset;
        pnr_stats.heap_blocks--;
    }
    if (previous!=UINT32_MAX && !at(previous)->used) {
        at(previous)->size+=sizeof(*b)+b->size; b->magic=0;
        if (after<PNR_HEAP_BYTES) at(after)->previous=previous;
        pnr_stats.heap_blocks--;
    }
    return;
corrupt:
    fault(PNR_HEAP_CORRUPT);
}
int32_t pnr_os_allocate(uint32_t unused, void **out, uint32_t bytes)
{ (void)unused; if(!out) return PNSC_INVALID; *out=pnr_allocate(bytes); return *out?0:PNSC_IO; }
static struct lock *find_lock(void *key)
{ uint32_t i; for(i=0;i<PNR_LOCKS;i++) if(locks[i].key==(uintptr_t)key) return &locks[i]; return 0; }
int32_t pnr_lock_create(void *key, const char *name, uint32_t count)
{
    uint32_t i; (void)name;
    if (!key || count>PNR_SEMAPHORE_MAX || find_lock(key)) return fault(PNR_LOCK_FAULT);
    for(i=0;i<PNR_LOCKS;i++) if(!locks[i].key) {
        locks[i].key=(uintptr_t)key; locks[i].count=count;
        /* Original VBF uses a three-token cache semaphore. Admit only a
         * bounded token pool, never block or schedule another owner. A
         * zero-start event admits one signal before its next obtain. */
        locks[i].capacity=count?count:1;
        if(++pnr_stats.locks_live>pnr_stats.locks_peak) pnr_stats.locks_peak=pnr_stats.locks_live;
        return 0;
    }
    return fault(PNR_LOCK_FAULT);
}
int32_t pnr_lock_destroy(void *key)
{ struct lock *l=find_lock(key); if(!key || !l || l->count!=l->capacity) return fault(PNR_LOCK_FAULT); l->key=0; l->count=l->capacity=0; pnr_stats.locks_live--; return 0; }
int32_t pnr_lock_acquire(void *key)
{ struct lock *l=find_lock(key); if(!key || !l || !l->count) return fault(PNR_LOCK_FAULT); l->count--; return 0; }
int32_t pnr_lock_release(void *key)
{ struct lock *l=find_lock(key); if(!key || !l || l->count>=l->capacity) return fault(PNR_LOCK_FAULT); l->count++; return 0; }
int32_t pnr_diagnostic(const char *message)
{ (void)message; pnr_stats.diagnostics++; return 0; }
int32_t pnr_deny(void) { return fault(PNR_DENIED_ENTRY); }
#if defined(PNR_PHYSICAL31)
/* Physical builds retain original lower entry points. Accidental entry into
 * the logical-media shims fails; it cannot invoke host-sector transport. */
uint32_t pnr_lower_read(uint32_t device,uint32_t lba,uint32_t count,void *buffer)
{ (void)device;(void)lba;(void)count;(void)buffer;fault(PNR_LOWER_FAULT);return 0; }
uint32_t pnr_lower_write(uint32_t device,uint32_t lba,uint32_t count,const void *buffer)
{ (void)device;(void)lba;(void)count;(void)buffer;fault(PNR_LOWER_FAULT);return 0; }
int32_t pnr_lower_discard(uint32_t device,uint32_t lba,uint32_t count)
{ (void)device;(void)lba;(void)count;return fault(PNR_LOWER_FAULT); }
int32_t pnr_lower_sync(void *unused)
{
    if(pnr_stats.fault) return PNSC_IO;
    pnr_stats.lower_calls++;
    return pnr_physical31_sync(unused)?fault(PNR_LOWER_FAULT):0;
}
#else
static uint32_t lower(uint32_t op, uint32_t device, uint32_t lba, uint32_t count, void *buffer)
{
    uint32_t done=0; uint8_t *p=buffer;
    if (pnr_stats.fault || device!=(uintptr_t)(driver+8) || !count || lba>=pnr_configuration.outer_sectors ||
        count>pnr_configuration.outer_sectors-lba || count>UINT32_MAX/2048 ||
        !(range((uintptr_t)p,count*2048,PNR_PRIVATE_LO,PNR_PRIVATE_HI) ||
          range((uintptr_t)p,count*2048,0x10000000,0x10c00000))) {
        fault(PNR_LOWER_FAULT); return 0;
    }
    while(done<count) {
        uint32_t n=count-done; if(n>4) n=4;
        if(op==2) copy(pnr_lower_buffer,p+done*2048,n*2048);
        pnr_stats.lower_calls++;
        if(pnr_model_transport(op,lba+done,n,pnr_lower_buffer)) { fault(PNR_LOWER_FAULT); return done; }
        if(op==1) copy(p+done*2048,pnr_lower_buffer,n*2048);
        done+=n; pnr_stats.lower_completed_sectors+=n;
    }
    return done;
}
uint32_t pnr_lower_read(uint32_t device, uint32_t lba, uint32_t count, void *buffer)
{ return lower(1,device,lba,count,buffer); }
uint32_t pnr_lower_write(uint32_t device, uint32_t lba, uint32_t count, const void *buffer)
{ return lower(2,device,lba,count,(void *)buffer); }
int32_t pnr_lower_discard(uint32_t device, uint32_t lba, uint32_t count)
{
    if(pnr_stats.fault || device!=(uintptr_t)(driver+8) || lba>pnr_configuration.outer_sectors || count>pnr_configuration.outer_sectors-lba)
        return fault(PNR_LOWER_FAULT);
    return 0; /* Advisory-only, no erase, allocation or durability promise. */
}
int32_t pnr_lower_sync(void *unused)
{
    (void)unused; if(pnr_stats.fault) return PNSC_IO;
    pnr_stats.lower_calls++;
    return pnr_model_transport(3,0,0,0)?fault(PNR_LOWER_FAULT):0;
}
#endif
#if defined(PN_RESIDENT_FORMAT3)
static int32_t format3_lease(void *unused,uint32_t epoch)
{
    (void)unused;
    return epoch==pnr_configuration.epoch && pnr_stats.busy && !pnr_stats.fault &&
        (lifecycle==PNR_INITIALIZING || lifecycle==PNR_LIVE) ? 0:PNSC_EPOCH;
}
#endif
#if defined(PN_RESIDENT_NEST)
uint32_t pnnest_stock31_bound_volume_bytes(void)
{
    return pnr_configuration.outer_sectors<=UINT32_MAX/2048u?
        pnr_configuration.outer_sectors*2048u:0;
}
static int nest_lease(void *unused,uint32_t epoch)
{
    (void)unused;
    return epoch==pnr_configuration.epoch && pnr_stats.busy && pnr_stats.mounted &&
        !pnr_stats.fault && (lifecycle==PNR_INITIALIZING||lifecycle==PNR_LIVE)?0:PNNEST_BUSY;
}
static void nest_bind(void)
{
    const struct pnr_nest_authority *a=&pnr_nest_authority;
    if(a->magic!=PNR_NEST_AUTHORITY_MAGIC||a->version!=1||
       a->epoch!=pnr_configuration.epoch||a->bytes!=sizeof(*a))return;
    if(!pnnest_rel31_cm_api()||!pnns_cm31_api())return;
    (void)pnnest_rel31_bind(&pnr_nest_source,pnnest_rel31_cm_api(),
        a->source_queue_native,a->epoch,nest_lease,0);
    (void)pnns_bind(&pnr_nest_destination,pnns_cm31_api(),
        a->destination_docs_native,a->epoch,nest_lease,0);
}
static int nest_blocks_storage(void)
{
    return pnns_blocks_storage(&pnr_nest_destination)||
        (pnr_nest_source.faulted&&pnr_nest_source.opened!=pnr_nest_source.closed);
}
static void nest_request(uint32_t op,void *payload)
{
    if(op==PNR_NEST_READ){
        struct pnnest_rel31_request *q=payload;
        if(pnr_nest_source.api){q->returned=0;q->status=pnnest_rel31_request(&pnr_nest_source,q);}
        else {q->status=PNNEST_UNSUPPORTED;q->returned=0;}
    }else{
        struct pnns_request *q=payload;
        (void)pnns_request(&pnr_nest_destination,q);
    }
}
#endif
int32_t pnr_initialize(void)
{
    typedef int32_t (*call0)(void);
#if !defined(PNR_PHYSICAL31)
    uint32_t *descriptor=(void *)PNR31_FX_DESCRIPTOR, *registry=(void *)PNR31_FX_REGISTRY;
    uint32_t *mount=(void *)PNR31_FX_MOUNT;
    typedef int32_t (*call2)(void *,uint32_t);
#endif
    if(lifecycle!=PNR_COLD || pnr_runtime_reset()) return PNSC_STATE;
    if(!configuration_valid()) return fault(PNR_FILE_FAULT);
    lifecycle=PNR_INITIALIZING; pnr_stats.busy=1;
#if defined(PNR_PHYSICAL31)
    if(pnr_physical31_setup(pnr_configuration.outer_sectors)) goto failed;
#else
    zero(disk,sizeof(disk));zero(driver,sizeof(driver));zero(private_disk,sizeof(private_disk));
    *(uint32_t *)(driver+8)=(uintptr_t)disk; *(uint32_t *)PNR31_FX_DRIVER_SLOT=(uintptr_t)driver;
    *(uint32_t *)(disk+0x28)=2048;
    if(((call2)PNR31_GEOMETRY)(disk+0x34,pnr_configuration.outer_sectors)!=1) goto failed;
    zero(descriptor,44); descriptor[0]=PNR31_FX_OP0;descriptor[1]=PNR31_FX_OP1;
    descriptor[2]=PNR31_FX_OP2;descriptor[3]=PNR31_FX_OP3;descriptor[4]=PNR31_FX_OP4;
    descriptor[6]=1;copy((uint8_t *)descriptor+0x24,"fx0\0fx\0",7);
    zero(registry,36);registry[0]=1;registry[4]=(uintptr_t)private_disk;registry[5]=(uintptr_t)descriptor;
    copy((uint8_t *)registry+28,"fx0\0",4);zero(mount,40);mount[3]=1;
#endif
    if(((call0)PNR31_VFS_INIT)() || ((call0)PNR31_REL_INIT)() ||
       ((int32_t (*)(uint32_t,uint32_t))PNSC_REL31_MOUNT)(0,0)) goto failed;
    if(pnr_stats.fault) goto failed;
    pnr_stats.mounted=1;
#if defined(PN_RESIDENT_FORMAT3)
    {
        struct pnr3_config cfg;
        copy(cfg.uuid,pnr_configuration.identity.uuid,16);
        cfg.sectors=pnr_configuration.identity.sectors; cfg.epoch=pnr_configuration.epoch;
        cfg.payload=pnr_configuration.payload_ptr; cfg.path="A:\\phoe-os.pnsc";
        if(pnr3_init(&pnr_format3,&cfg,format3_lease,0,pnr_lower_sync,0)) goto failed;
    }
#else
    if(pnsc_rel31_configure(&file_api,&owner,pnr_lower_sync,0,pnr_configuration.epoch) ||
       pnsc_init(&pnr_container,&file_api,&owner,"A:\\phoe-os.pnsc",&pnr_configuration.identity,
                 pnr_configuration.epoch,pnr_configuration.payload_ptr,
                 pnr_configuration.payload_ptr+PNSC_BUFFER_BYTES) ||
       pnsc_bind(&binding,&pnr_container,pnr_configuration.epoch)) goto failed;
#endif
    if(pnr_stats.fault) goto failed;
#if defined(PN_RESIDENT_NEST)
    nest_bind();
#endif
    pnr_stats.initialized=1; pnr_stats.busy=0; lifecycle=PNR_LIVE; return 0;
failed:
    pnr_stats.busy=0; return fault(PNR_FILE_FAULT);
}
int32_t pnr_service_entry(struct pnr_request *request)
{
    struct pnr_request r; int32_t result=PNSC_INVALID;
    /* Never touch caller-selected gateway code or configuration words. */
    if(!configuration_valid() || (uintptr_t)request!=pnr_configuration.request_ptr)
        return PNSC_INVALID;
    copy(&r,request,sizeof(r)); request->status=PNSC_INVALID; request->completed=0;
    if(r.magic!=PNR_MAGIC || r.version!=PNR_VERSION || r.epoch!=pnr_configuration.epoch ||
       !r.sequence || r.sequence<=pnr_stats.last_sequence || pnr_stats.busy) return PNSC_INVALID;
    if(r.op==PNR_READ || r.op==PNR_WRITE) {
        if(!r.count || r.count>4 || r.lba>=pnr_configuration.identity.sectors ||
           r.count>pnr_configuration.identity.sectors-r.lba ||
           r.payload!=pnr_configuration.payload_ptr) return PNSC_INVALID;
#if defined(PN_RESIDENT_NEST)
    } else if(r.op==PNR_NEST_READ||r.op==PNR_NEST_DESTINATION){
        uint32_t bytes=r.op==PNR_NEST_READ?sizeof(struct pnnest_rel31_request):sizeof(struct pnns_request);
        if(r.lba||r.count!=bytes||r.payload!=pnr_configuration.payload_ptr)return PNSC_INVALID;
#endif
    } else if(r.lba || r.count || r.payload || r.op<PNR_SYNC || r.op>PNR_STATUS) return PNSC_INVALID;
    if(r.op==PNR_INIT) {
        if(lifecycle!=PNR_COLD || pnr_stats.initialized || pnr_stats.mounted || pnr_stats.fault) result=PNSC_STATE;
        else result=pnr_initialize();
    } else {
        if(lifecycle!=PNR_LIVE || !pnr_stats.initialized || pnr_stats.fault) result=PNSC_STATE;
        else {
            pnr_stats.busy=1;
#if defined(PN_RESIDENT_NEST)
            if((r.op==PNR_WRITE||r.op==PNR_SYNC||r.op==PNR_SHUTDOWN)&&nest_blocks_storage())
                result=PNNEST_BUSY;
            else if(r.op==PNR_NEST_READ||r.op==PNR_NEST_DESTINATION){
                if(!pnr_stats.mounted)result=PNSC_STATE;
                else {nest_request(r.op,(void *)r.payload);result=0;}
            }else
#endif
            if(r.op==PNR_READ || r.op==PNR_WRITE) {
#if defined(PN_RESIDENT_FORMAT3)
                result=r.op==PNR_READ ? pnr3_read(&pnr_format3,r.lba,(void *)r.payload,r.count) :
                                       pnr3_write(&pnr_format3,r.lba,(const void *)r.payload,r.count);
#else
                result=pnsc_transfer(&binding,r.op,r.lba,(void *)r.payload,r.count);
                if(!result && r.op==PNR_WRITE) {
                    result=pnsc_rel31_flush_file(pnr_container.fd);
                    if(!result) result=pnr_lower_sync(0);
                }
#endif
                if(!result) { if(r.op==PNR_READ) pnr_stats.reads++; else pnr_stats.writes++; }
            } else if(r.op==PNR_SYNC) {
#if defined(PN_RESIDENT_FORMAT3)
                result=pnr3_sync(&pnr_format3);
#else
                result=pnsc_transfer(&binding,PNVB_SYNC,0,0,0);
#endif
                if(!result) pnr_stats.syncs++;
            } else if(r.op==PNR_SHUTDOWN) {
#if defined(PN_RESIDENT_FORMAT3)
                result=pnr3_close(&pnr_format3);
#if defined(PNR_PHYSICAL31)
                if(!result) result=pnr_physical31_release();
#endif
#else
                result=pnsc_shutdown(&pnr_container,pnr_configuration.epoch);
                if(!result) result=((int32_t (*)(uint32_t))PNSC_REL31_UNMOUNT)(0);
                if(!result) result=pnr_lower_sync(0);
#endif
                if(!result) {
                    pnr_stats.initialized=0; pnr_stats.mounted=0;
#if !defined(PN_RESIDENT_FORMAT3)
                    owner.active=0; binding.context=0; binding.epoch=0;
#endif
                    lifecycle=PNR_CLOSED;
                }
            } else result=0;
            pnr_stats.busy=0;
            if(result
#if defined(PN_RESIDENT_NEST)
               && result!=PNNEST_BUSY
#endif
              ) fault(PNR_FILE_FAULT);
        }
    }
    if(pnr_stats.fault && !result) result=PNSC_IO;
    pnr_stats.last_sequence=r.sequence;pnr_stats.calls++;
    request->completed=!result && (r.op==PNR_READ || r.op==PNR_WRITE)?r.count:0;
    request->status=result; return result;
}
