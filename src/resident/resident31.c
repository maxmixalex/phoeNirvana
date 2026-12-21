extern const char pnr_disk_path[128];
#include "resident_init31_platform.h"
#include "resident31.h"
#include "rel31_file_service.h"
#if defined(PN_RESIDENT_NEST)
#include "../nest/pn_nest_commit31.h"
#include "../nest/pn_nest_journal31.h"
#if !defined(PN_RESIDENT_FORMAT3)
#error PN_RESIDENT_NEST_requires_format3
#endif
#include "../nest/pn_nest_rel31.h"
#include "../nest/pn_nest_stock31.h"
#include "../native_app/pn_ndless_resource.h"
const uint32_t pnr_ndless_resource_protocol[PNND_PROTOCOL_WORDS]=PNND_PROTOCOL_VALUES;
/* The published authority is mapped by one retained page. Keep its complete
 * 528-byte object inside that page when neighboring native state grows. */
/* The paired image validator requires the complete authority to fit one
 * private RW page. Avoid 1KiB padding amplification when bounded state grows. */
struct pnr_nest_authority pnr_nest_authority __attribute__((aligned(16)));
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
/* Policy 2 admits only fixed captured routes. New exports target Documents;
 * route 0 remains available solely to interpret legacy pending transactions.
 * No guest-controlled path can replace either captured root. */
const uint32_t pnr_nest_destination_queue = 2;
uint32_t pnr_nest_route;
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
#if defined(PNR_PHYSICAL31)
struct pnnest_commit31_receipt pnr_nest_commit_receipt;
struct pnnj31 pnr_nest_journal;
struct pnr_nest_source_hold {
    uint32_t active,bytes,read,eof,identity[3];int32_t fd;
    char relative[256],native[256];CSha256 sha;uint8_t digest[32];
};
static struct pnr_nest_source_hold nest_source_hold;
/* This is a current-lease membership set, not a persistent object identity.
 * Keep exact SHA-256 path commitments rather than 128 duplicate 256-byte
 * strings. Every operation still validates the full supplied relative path
 * beneath the single journal root and retains the exclusive namespace lease. */
struct pnr_nest_source_entry {uint8_t path[32];uint32_t bytes;uint8_t kind,copied,removed,pad;};
static struct pnr_nest_source_entry *nest_source_entries;
static uint32_t nest_source_tree,nest_source_count,nest_source_expected,nest_source_current;
static uint32_t nest_authorization_commit;
static CSha256 nest_source_tree_digest;
const uint32_t pnr_nest_session_bytes=sizeof(nest_source_hold)+sizeof(nest_source_entries)+
    sizeof(nest_source_tree_digest)+5*sizeof(uint32_t);
const uint32_t pnr_nest_tree_peak_bytes=128*sizeof(struct pnr_nest_source_entry);
const uint32_t pnr_nest_journal_bytes=sizeof(struct pnnj31);
const uint32_t pnr_nest_commit_protocol=3;
static int32_t nest_commit_lease(void *owner,uint32_t epoch){return nest_lease(owner,epoch);}
static int nest_commit_with(int32_t fd,int32_t anchor,int full)
{
    if(nest_lease(0,pnr_configuration.epoch)||
       pnr_format3.state!=PNR3_READY||pnr_format3.busy||
       pnr_format3.transaction.state!=PNST_READY||
       pnr_format3.file.fd<0||fd<0||anchor<0){
        if(!pnr_stats.fault)pnr_stats.fault=PNR_LOWER_FAULT;
        return PNNEST_BUSY;
    }
    if(pnr_nest_commit_receipt.state&&pnr_nest_commit_receipt.state!=2)return PNNEST_IO;
    for(uint32_t i=0;i<sizeof(pnr_nest_commit_receipt)/4;i++)
        ((uint32_t *)&pnr_nest_commit_receipt)[i]=0;
    int rc=(full?pnnest_commit31_volume:pnnest_commit31_file)(&pnr_nest_commit_receipt,fd,anchor,
        pnr_configuration.epoch,nest_commit_lease,0);
    if(rc&&!pnr_stats.fault)pnr_stats.fault=PNR_LOWER_FAULT;
    return rc;
}
__attribute__((noinline)) static int nest_commit(int32_t fd,int32_t anchor){return nest_commit_with(fd,anchor,0);}
int pnnest_stock31_commit_file(int32_t fd)
{
    /* Adoption becomes active only AFTER its new authorization was committed
     * and the actual writer was closed. The narrow live call scope admits
     * that writer without granting source-removal authority beforehand. */
    if((!pnr_nest_journal.active&&!nest_authorization_commit)||
       pnr_nest_journal.writer!=fd)return PNNEST_BUSY;
    return nest_commit(fd,pnr_format3.file.fd);
}
static int nest_journal_commit(void *unused,int32_t fd)
{(void)unused;return pnnest_stock31_commit_file(fd);}
static int nest_journal_finish_barrier(void *unused)
{
    (void)unused;
    if(nest_lease(0,pnr_configuration.epoch)||!pnr_nest_journal.active||
       (pnr_nest_journal.phase!=PNNEST_PUBLISHED&&pnr_nest_journal.phase!=PNNEST_SOURCE_REMOVED)||pnr_nest_journal.writer>=0||
       pnr_nest_journal.reader>=0)return PNNEST_BUSY;
    /* Recovery may have performed only reads of the existing guest target.
     * Do not invent a write flag on the container. A separate original full-
     * volume commit uses the strictly same-volume retained descriptor pair. */
    const struct pnns_api *api=pnns_cm31_api();
    int32_t anchor=api->open(0,pnr_format3.cycle.path,0,PNNS_NATIVE_MODE);
    if(anchor<0||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
    int rc=nest_commit_with(pnr_format3.file.fd,anchor,1);
    if(rc)return rc;
    int32_t v=api->close(anchor);
    return v||nest_lease(0,pnr_configuration.epoch)?PNNEST_IO:0;
}
static int nest_journal_bind(void)
{
    if(nest_lease(0,pnr_configuration.epoch)||pnr_format3.state!=PNR3_READY||pnr_format3.busy)
        return PNNEST_BUSY;
    if(!pnr_nest_journal.api){
        int rc=pnnj31_bind(&pnr_nest_journal,pnns_cm31_api(),pnr_nest_authority.source_queue_native,
            pnr_configuration.identity.uuid,pnr_configuration.epoch,nest_lease,
            nest_journal_commit,nest_journal_finish_barrier,0);
        if(rc)return rc;
    }
    return 0;
}
static int nest_select_route(uint32_t route)
{
    if(route>PNNS_ROUTE_LEGACY_SOURCE)return PNNEST_INVALID;
    if(nest_lease(0,pnr_configuration.epoch)||pnr_nest_source.busy||pnr_nest_source.faulted||
       pnr_nest_source.opened!=pnr_nest_source.closed||nest_source_hold.active||nest_source_tree||
       pnr_nest_journal.active||pnr_nest_destination.busy||pnns_blocks_storage(&pnr_nest_destination)||
       pnr_nest_destination.durable)return PNNEST_BUSY;
    int rc=nest_journal_bind();if(rc)return rc;
    const char*root=route?pnr_nest_authority.destination_docs_native:pnr_nest_authority.source_queue_native;
    rc=pnnj31_select_route(&pnr_nest_journal,route,root);if(rc)return rc;
    rc=pnns_select_root(&pnr_nest_destination,root);if(rc)return rc;
    pnr_nest_route=route;return 0;
}
static int nest_journal_start(uint32_t direction,uint32_t phase,const char *name,uint32_t kind,
    uint32_t bytes,uint32_t entries)
{
    if(direction==PNNEST_OUTBOUND&&phase==PNNJ_BEGIN&&pnr_nest_route==PNNS_ROUTE_LEGACY)
        return PNNEST_INVALID;
    int rc=nest_journal_bind();if(rc)return rc;
    uint8_t stamp[16];uint32_t seq=pnr_nest_destination.last_sequence;
    copy(stamp,&pnr_configuration.epoch,4);copy(stamp+4,&seq,4);
    copy(stamp+8,&pnr_format3.transaction.last_txid,8);
    if(phase==PNNJ_INSPECT)return pnnj31_inspect(&pnr_nest_journal,name,direction,kind);
    return pnnj31_begin(&pnr_nest_journal,name,direction,kind,bytes,entries,
        phase==PNNJ_BEGIN?seq:0,stamp);
}
static int nest_journal_adopt_to(const uint8_t digest[32],uint32_t through){
    uint8_t stamp[16];uint32_t seq=pnr_nest_destination.last_sequence;
    if(!seq||nest_authorization_commit||nest_lease(0,pnr_configuration.epoch))return PNNEST_BUSY;
    /* Native REL descriptors and CM24 stat fields identify an object only
     * while its original exclusive lease is still held. A fresh recovery
     * choice plus identical path/bytes cannot identify the pre-reset source:
     * it may have been removed and recreated in either original system.
     * Retain every such source. Only the separate pending-finish caller,
     * after source absence and complete target verification, may adopt the
     * journal for metadata cleanup; it never invokes a source-delete API. */
    if(through!=PNNEST_SOURCE_REMOVED||pnr_nest_journal.phase<PNNEST_PUBLISHED)
        return PNNEST_CONFLICT;
    copy(stamp,&pnr_configuration.epoch,4);copy(stamp+4,&seq,4);
    copy(stamp+8,&pnr_format3.transaction.last_txid,8);
    nest_authorization_commit=1;
    int rc=pnnj31_adopt(&pnr_nest_journal,digest,stamp);
    nest_authorization_commit=0;
    while(!rc&&pnr_nest_journal.phase<through)rc=pnnj31_phase(&pnr_nest_journal,pnr_nest_journal.phase+1,digest);
    return rc;
}
static int nest_restart_allowed(void){
    if(nest_lease(0,pnr_configuration.epoch)||!pnr_nest_journal.api||
       pnr_nest_journal.epoch!=pnr_configuration.epoch)return PNNEST_BUSY;
    if(pnr_nest_journal.faulted)return PNNEST_IO;
    /* The missing target does not establish the current source's original
     * generation either. Refuse before creating another staging object;
     * copying it first would still be unable to grant safe source removal. */
    return PNNEST_CONFLICT;
}
int pnnest_stock31_transaction(uint32_t phase,const char *name,uint32_t kind,
    uint32_t bytes,uint32_t entries,const uint8_t *digest)
{
    int rc;
    if(phase==PNNJ_PROBE||phase==PNNJ_BEGIN||phase==PNNJ_INSPECT)
        rc=nest_journal_start(PNNEST_OUTBOUND,phase,name,kind,bytes,entries);
    else if(phase==PNNJ_ADOPT)
        rc=pnr_nest_journal.cleanup_only||(kind==2&&(pnr_nest_journal.kind!=2||pnr_nest_journal.phase<2))?PNNEST_CONFLICT:nest_journal_adopt_to(digest,3);
    else if(phase==PNNJ_RESTART_ALLOWED){
        rc=nest_restart_allowed();
        if(!rc&&entries&&(pnr_nest_journal.kind!=kind||pnr_nest_journal.bytes!=bytes||pnr_nest_journal.entries!=entries))rc=PNNEST_CONFLICT;
    }
    else if(phase==PNNJ_RESTART_READY){
        rc=nest_restart_allowed();if(!rc)rc=nest_journal_adopt_to(digest,2);
    }
    else if(phase==PNNJ_REMOVED&&pnr_nest_journal.active&&pnr_nest_journal.phase==4)rc=0;
    else if(phase>=PNNJ_READY&&phase<=PNNJ_REMOVED)
        rc=pnnj31_phase(&pnr_nest_journal,phase,digest);
    else if(phase==PNNJ_FINISH)rc=pnnj31_finish(&pnr_nest_journal);
    else if(phase==PNNJ_CANCEL)rc=pnr_nest_journal.active?pnnj31_cancel(&pnr_nest_journal):0;
    else rc=PNNEST_INVALID;
    if((rc==PNNEST_IO||rc==PNNEST_CORRUPT)&&!pnr_stats.fault)pnr_stats.fault=PNR_LOWER_FAULT;
    return rc;
}
static int nest_equal(const void*a,const void*b,uint32_t n){const uint8_t*p=a,*q=b;while(n--)if(*p++!=*q++)return 0;return 1;}
static uint32_t nest_length(const char*s){for(uint32_t i=0;i<256;i++)if(!s[i])return i;return 256;}
static int nest_source_identity(void)
{
    struct pnr_nest_source_hold*s=&nest_source_hold;uint32_t id[3];
    if(!s->active||s->fd<0||nest_lease(0,pnr_configuration.epoch))return PNNEST_BUSY;
    int rc=pnnest_commit31_identity(s->fd,id);
    return rc?rc:!nest_equal(id,s->identity,sizeof id)||nest_lease(0,pnr_configuration.epoch)?PNNEST_IO:0;
}
static int nest_source_close(void)
{
    struct pnr_nest_source_hold*s=&nest_source_hold;int rc=nest_source_identity();if(rc)return rc;
    int32_t v=pnns_cm31_api()->close(s->fd);
    if(v||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
    s->fd=-1;s->active=0;++pnr_nest_source.closed;return 0;
}
static int nest_source_path(const char*name,int child)
{
    if(!pnnest_path_valid(name))return 0;
    uint32_t n=nest_length(pnr_nest_journal.name);
    if(child)return nest_source_tree&&nest_equal(name,pnr_nest_journal.name,n)&&name[n]=='/';
    for(uint32_t i=0;name[i];i++)if(name[i]=='/')return 0;
    return 1;
}
static int nest_source_open(const char*name,uint32_t bytes,int child)
{
    struct pnr_nest_source_hold*s=&nest_source_hold;const struct pnns_api*a=pnns_cm31_api();
    if(s->active||pnr_nest_journal.cleanup_only||!nest_source_path(name,child)||bytes>PNNEST_MAX_FILE_BYTES)return PNNEST_INVALID;
    uint32_t n=nest_length(pnr_nest_authority.source_queue_native),m=nest_length(name);
    if(n+m>=256)return PNNEST_LIMIT;
    copy(s->native,pnr_nest_authority.source_queue_native,n);
    for(uint32_t i=0;i<=m;i++)s->native[n+i]=name[i]=='/'?'\\':name[i];
    copy(s->relative,name,m+1);
    if(nest_lease(0,pnr_configuration.epoch))return PNNEST_BUSY;
    uint8_t attr=0;int32_t v=a->attributes(&attr,s->native);
    if(nest_lease(0,pnr_configuration.epoch)||v)return PNNEST_IO;
    if(attr&30u)return PNNEST_CONFLICT;
    s->fd=a->open(0,s->native,0,PNNS_NATIVE_MODE);
    if(s->fd>=0){s->active=1;++pnr_nest_source.opened;}
    if(s->fd<0||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
    int rc=pnnest_commit31_identity(s->fd,s->identity);if(rc)return rc;
    uint32_t container[3];rc=pnnest_commit31_identity(pnr_format3.file.fd,container);if(rc)return rc;
    if(container[1]!=s->identity[1]||container[0]==s->identity[0])return PNNEST_CONFLICT;
    v=a->seek(s->fd,0,2);if(v<0||(uint32_t)v!=bytes||nest_source_identity())return PNNEST_CONFLICT;
    s->bytes=bytes;s->read=s->eof=0;Sha256_Init(&s->sha);return 0;
}
static int nest_source_read(struct pnnest_rel31_request*q)
{
    struct pnr_nest_source_hold*s=&nest_source_hold;const struct pnns_api*a=pnns_cm31_api();
    char path[256];copy(path,q->path,256);q->returned=0;
    if(q->operation!=PNNEST_REL31_READ||!q->sequence||q->sequence<=pnr_nest_source.last_sequence||
       nest_length(path)==256||!nest_equal(path,s->relative,nest_length(s->relative)+1)||
       q->expected_size!=s->bytes||q->offset!=s->read||!q->bytes||q->bytes>1024||s->eof)return PNNEST_INVALID;
    int rc=nest_source_identity();if(rc)return rc;
    uint32_t expected=s->bytes-s->read;if(expected>q->bytes)expected=q->bytes;
    int32_t v=a->seek(s->fd,(int32_t)s->read,0);
    if(v!=(int32_t)s->read||nest_source_identity())return PNNEST_IO;
    v=a->read(s->fd,pnr_nest_source.bounce,q->bytes);
    if(v!=(int32_t)expected||nest_source_identity())return PNNEST_IO;
    if(expected){Sha256_Update(&s->sha,pnr_nest_source.bounce,expected);s->read+=expected;}
    else{s->eof=1;Sha256_Final(&s->sha,s->digest);}
    copy(q->data,pnr_nest_source.bounce,expected);q->returned=expected;q->size=s->bytes;
    pnr_nest_source.last_sequence=q->sequence;return 0;
}
static int nest_root_path(const char*root,const char*name,char path[256]){
    uint32_t n=nest_length(root),m=nest_length(name);
    if(!pnnest_path_valid(name)||n+m>=256)return PNNEST_INVALID;
    copy(path,root,n);
    for(uint32_t i=0;i<=m;i++)path[n+i]=name[i]=='/'?'\\':name[i];
    return 0;
}
static int nest_tree_native(const char*name,char path[256]){
    return nest_root_path(pnr_nest_authority.source_queue_native,name,path);
}
static int nest_target_read_allowed(const struct pnnest_rel31_request*q){
    if(q->operation==PNNEST_REL31_JOURNALS)return 1;
    /* A routed recovery reader may inspect only its exact journal target,
     * never enumerate/read arbitrary original Documents or sibling files. */
    if(pnr_nest_journal.faulted||pnr_nest_journal.direction!=2||pnr_nest_journal.phase<2||
       pnr_nest_journal.route!=pnr_nest_route)return 0;
    uint32_t n=nest_length(pnr_nest_journal.name),m=nest_length(q->path);
    if(!n||n>=256||m>=256||m<n||!nest_equal(q->path,pnr_nest_journal.name,n))return 0;
    if(m==n)return q->operation==(pnr_nest_journal.kind==PNNEST_DIRECTORY?PNNEST_REL31_LIST:PNNEST_REL31_READ);
    return pnr_nest_journal.kind==PNNEST_DIRECTORY&&q->path[n]=='/'&&
        (q->operation==PNNEST_REL31_LIST||q->operation==PNNEST_REL31_READ);
}
static int nest_tree_release(void){
    if(nest_source_entries){pnr_free(nest_source_entries);nest_source_entries=0;}
    nest_source_tree=0;return pnr_stats.fault?PNNEST_IO:0;
}
static int nest_tree_find(const char*name){
    uint32_t n=nest_length(name);if(n==256)return -1;
    uint8_t hash[32];CSha256 sha;Sha256_Init(&sha);Sha256_Update(&sha,(const uint8_t*)name,n+1);Sha256_Final(&sha,hash);
    for(uint32_t i=0;i<nest_source_count;i++)if(nest_equal(hash,nest_source_entries[i].path,32))return (int)i;
    return -1;
}
static void nest_tree_path(struct pnr_nest_source_entry*e,const char*name){
    CSha256 sha;Sha256_Init(&sha);Sha256_Update(&sha,(const uint8_t*)name,nest_length(name)+1);Sha256_Final(&sha,e->path);
}
static int nest_tree_add(const char*name,uint32_t kind,uint32_t bytes){
    if(!nest_source_path(name,1)||nest_source_count>=nest_source_expected||nest_tree_find(name)>=0)return PNNEST_CONFLICT;
    struct pnr_nest_source_entry*e=&nest_source_entries[nest_source_count];zero(e,sizeof(*e));
    nest_tree_path(e,name);e->kind=(uint8_t)kind;e->bytes=bytes;
    nest_source_current=nest_source_count++;return 0;
}
static void nest_tree_digest_entry(struct pnr_nest_source_entry*e,const char*name,const uint8_t*digest){
    uint8_t kind=(uint8_t)e->kind;Sha256_Update(&nest_source_tree_digest,&kind,1);
    Sha256_Update(&nest_source_tree_digest,(const uint8_t*)name,nest_length(name)+1);
    if(e->kind==PNNEST_REGULAR)Sha256_Update(&nest_source_tree_digest,digest,32);
}
static int nest_inbound_tree(uint32_t op,const char*name,uint32_t bytes,uint32_t kind,uint32_t mode,uint8_t digest[32]){
    const struct pnns_api*a=pnns_cm31_api();char path[256];uint8_t attr=0;int rc;int32_t v;
    if(op==PNNS_IN_TREE_PROBE||op==PNNS_IN_TREE_BEGIN||op==PNNS_IN_TREE_REOPEN){
        if(nest_source_tree||nest_source_hold.active||kind<1||kind>128||mode>1)return PNNEST_INVALID;
        rc=nest_tree_native(name,path);if(rc)return rc;
        v=a->attributes(&attr,path);if(v||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
        if((attr&30u)!=16u)return PNNEST_CONFLICT;
        if(op==PNNS_IN_TREE_REOPEN){
            rc=nest_journal_start(1,PNNJ_INSPECT,name,2,0,1);
            if(rc!=PNNEST_PENDING_DURABILITY)return rc?rc:PNNEST_CONFLICT;
            if(mode){
                rc=nest_restart_allowed();if(rc)return rc;
                if(bytes!=pnr_nest_journal.bytes||kind!=pnr_nest_journal.entries)return PNNEST_CONFLICT;
            }else if(pnr_nest_journal.phase<2)return PNNEST_CONFLICT;
        }
        if(op!=PNNS_IN_TREE_PROBE){
            if(nest_source_entries)return PNNEST_BUSY;
            nest_source_entries=pnr_allocate(kind*sizeof(*nest_source_entries));
            if(!nest_source_entries)return pnr_stats.fault?PNNEST_IO:PNNEST_NO_MEMORY;
        }
        if(op!=PNNS_IN_TREE_REOPEN){
            rc=nest_journal_start(1,op==PNNS_IN_TREE_BEGIN?PNNJ_BEGIN:PNNJ_PROBE,name,2,bytes,kind);
            if(rc){if(rc!=PNNEST_IO&&rc!=PNNEST_CORRUPT&&rc!=PNNEST_BUSY){int released=nest_tree_release();if(released)return released;}return rc;}
        }
        if(op==PNNS_IN_TREE_PROBE)return 0;
        nest_source_tree=op==PNNS_IN_TREE_REOPEN?(mode?2:3):1;
        nest_source_count=1;nest_source_expected=kind;Sha256_Init(&nest_source_tree_digest);
        zero(nest_source_entries,kind*sizeof(*nest_source_entries));
        nest_tree_path(&nest_source_entries[0],name);nest_source_entries[0].kind=2;nest_source_entries[0].copied=1;return 0;
    }
    if(!nest_source_tree||pnr_nest_journal.direction!=1||mode)return PNNEST_INVALID;
    int collecting=nest_source_tree==1?(pnr_nest_journal.active&&pnr_nest_journal.phase==1):!pnr_nest_journal.active;
    if(op==PNNS_IN_TREE_DIR||op==PNNS_IN_TREE_FILE){
        if(!collecting||nest_source_hold.active)return PNNEST_INVALID;
        rc=nest_tree_add(name,op==PNNS_IN_TREE_DIR?2:1,op==PNNS_IN_TREE_DIR?0:bytes);if(rc)return rc;
        if(op==PNNS_IN_TREE_FILE)return nest_source_open(name,bytes,1);
        rc=nest_tree_native(name,path);if(rc)return rc;
        v=a->attributes(&attr,path);if(v||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
        if((attr&30u)!=16u)return PNNEST_CONFLICT;
        nest_source_entries[nest_source_current].copied=1;nest_tree_digest_entry(&nest_source_entries[nest_source_current],name,0);return 0;
    }
    if(op==PNNS_IN_TREE_FILE_END){
        struct pnr_nest_source_entry*e=&nest_source_entries[nest_source_current];
        if(!collecting||!nest_source_hold.eof||!nest_equal(digest,nest_source_hold.digest,32)||
           nest_tree_find(nest_source_hold.relative)!=(int)nest_source_current||e->copied)return PNNEST_INVALID;
        rc=nest_source_close();if(rc)return rc;e->copied=1;nest_tree_digest_entry(e,nest_source_hold.relative,digest);return 0;
    }
    if(nest_source_hold.active)return PNNEST_BUSY;
    if(op==PNNS_IN_TREE_READY){
        if(!collecting||nest_source_count!=nest_source_expected)return PNNEST_CONFLICT;
        for(uint32_t i=0;i<nest_source_count;i++)if(!nest_source_entries[i].copied)return PNNEST_CONFLICT;
        if(nest_source_tree==3){
            /* The caller first read the ENTIRE committed target tree, then
             * compared every current remaining source under this same lease. */
            if(!nest_equal(digest,pnr_nest_journal.digest,32))return PNNEST_CONFLICT;
            rc=nest_journal_adopt_to(digest,3);
        }else{
            Sha256_Final(&nest_source_tree_digest,digest);
            rc=nest_source_tree==2?nest_journal_adopt_to(digest,2):pnnj31_phase(&pnr_nest_journal,2,digest);
        }
        if(!rc)nest_source_tree=1;
        return rc;
    }
    if(!pnr_nest_journal.active)return PNNEST_INVALID;
    if(op==PNNS_IN_TREE_PUBLISHED){if(!nest_equal(digest,pnr_nest_journal.digest,32))return PNNEST_CORRUPT;return pnnj31_phase(&pnr_nest_journal,3,digest);}
    if(pnr_nest_journal.phase<3||pnr_nest_journal.phase>4)return PNNEST_INVALID;
    if(op==PNNS_IN_TREE_DELETE){
        int found=nest_tree_find(name);if(found<0)return PNNEST_CONFLICT;
        struct pnr_nest_source_entry*e=&nest_source_entries[found];
        if(!e->copied||e->removed||e->kind!=kind||(kind==1&&e->bytes!=bytes))return PNNEST_CONFLICT;
        rc=nest_tree_native(name,path);if(rc)return rc;
        v=a->attributes(&attr,path);if(v||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
        if((attr&30u)!=(kind==2?16u:0u))return PNNEST_CONFLICT;
        if(kind==1){rc=nest_source_open(name,bytes,1);if(rc)return rc;rc=nest_source_close();if(rc)return rc;}
        v=kind==2?((int32_t(*)(const char*))(uintptr_t)0x103966e0u)(path):a->unlink(path);
        if(v||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
        v=a->attributes(&attr,path);if(v!=PNNS_ABSENT||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
        e->removed=1;return nest_journal_finish_barrier(0);
    }
    if(op==PNNS_IN_TREE_FINISH){
        for(uint32_t i=0;i<nest_source_count;i++)if(!nest_source_entries[i].removed)return PNNEST_CONFLICT;
        if(pnr_nest_journal.phase<4){rc=pnnj31_phase(&pnr_nest_journal,4,pnr_nest_journal.digest);if(rc)return rc;}
        rc=pnnj31_finish(&pnr_nest_journal);if(!rc)rc=nest_tree_release();return rc;
    }
    return PNNEST_INVALID;
}
static int nest_inbound(struct pnns_request*q)
{
    uint32_t op=q->operation,sequence=q->sequence,bytes=q->total;char name[256];uint8_t digest[32];
    copy(name,q->name,256);copy(digest,q->data,32);
    q->source_delete_allowed=q->completed=q->verified=0;q->native_status=0;q->state=PNNS_IDLE;
    if(!sequence||sequence<=pnr_nest_destination.last_sequence||pnr_nest_destination.busy||
       pnns_blocks_storage(&pnr_nest_destination)||nest_lease(0,pnr_configuration.epoch))return PNNEST_BUSY;
    pnr_nest_destination.last_sequence=sequence;
    if(op==PNNS_SELECT_ROUTE){
        if(q->bytes||q->total||name[0])return PNNEST_INVALID;
        int rc=nest_select_route(q->offset);if(!rc)q->verified=pnr_nest_route;return rc;
    }
    if(op==PNNS_OUT_PROBE){
        if((q->offset!=1&&q->offset!=2)||q->bytes||bytes)return PNNEST_INVALID;
        int rc=nest_journal_start(2,PNNJ_INSPECT,name,q->offset,0,1);
        q->verified=pnr_nest_journal.phase;return rc;
    }
    if(op==PNNS_PENDING_INSPECT||op==PNNS_PENDING_FINISH){
        uint32_t direction=q->offset;
        if((direction!=1&&direction!=2)||q->bytes||bytes||nest_source_hold.active||nest_source_tree||
           pnr_nest_journal.active)return PNNEST_INVALID;
        int rc=nest_journal_bind();if(rc)return rc;
        if(op==PNNS_PENDING_INSPECT){
            rc=pnnj31_discover(&pnr_nest_journal,name,direction);
            if(rc!=PNNEST_PENDING_DURABILITY)return rc;
        }else if(pnr_nest_journal.direction!=direction||pnr_nest_journal.phase<3||
                 !nest_equal(name,pnr_nest_journal.name,256)||!nest_equal(digest,pnr_nest_journal.digest,32))return PNNEST_CONFLICT;
        /* The host side is rechecked during this same lease. Inbound cleanup
         * requires true source absence; outbound cleanup requires its actual
         * complete published target. No source-remove API is called here. */
        char path[256];uint8_t attr=0;
        int result=nest_root_path(direction==2?pnr_nest_destination.root:pnr_nest_authority.source_queue_native,
            pnr_nest_journal.name,path);if(result)return result;
        int32_t native=pnns_cm31_api()->attributes(&attr,path);
        if(nest_lease(0,pnr_configuration.epoch))return PNNEST_BUSY;
        if(native&&native!=PNNS_ABSENT)return PNNEST_IO;
        if(direction==1){if(native!=PNNS_ABSENT)return op==PNNS_PENDING_INSPECT?0:PNNEST_CONFLICT;}
        else if(native==PNNS_ABSENT||(attr&14u)||((attr&16u)?2u:1u)!=pnr_nest_journal.kind)return PNNEST_CONFLICT;
        if(op==PNNS_PENDING_INSPECT){
            copy(q->name,pnr_nest_journal.name,256);q->offset=pnr_nest_journal.kind;
            q->bytes=pnr_nest_journal.entries;q->total=pnr_nest_journal.bytes;q->verified=pnr_nest_journal.phase;
            copy(q->data,pnr_nest_journal.digest,32);return PNNEST_PENDING_DURABILITY;
        }
        rc=nest_journal_adopt_to(digest,4);
        if(!rc)rc=pnnj31_finish(&pnr_nest_journal);
        if(!rc)q->state=PNNS_COMPLETE;
        return rc;
    }
    if(op==PNNS_TREE_INSPECT){
        if((q->offset!=1&&q->offset!=2)||q->bytes||bytes)return PNNEST_INVALID;
        int rc=nest_journal_start(q->offset,PNNJ_INSPECT,name,2,0,1);
        if(rc!=PNNEST_PENDING_DURABILITY)return rc;
        q->verified=pnr_nest_journal.phase;q->total=pnr_nest_journal.bytes;q->bytes=pnr_nest_journal.entries;
        copy(q->data,pnr_nest_journal.digest,32);
        if(q->offset==2){
            char path[256];uint8_t attr;int result=nest_root_path(pnr_nest_destination.root,name,path);if(result)return result;
            int32_t v=pnns_cm31_api()->attributes(&attr,path);
            if(nest_lease(0,pnr_configuration.epoch))return PNNEST_BUSY;
            if(v&&v!=PNNS_ABSENT)return PNNEST_IO;
            q->completed=v==PNNS_ABSENT?0:(attr&14u)?PNNEST_OTHER:(attr&16u)?2:1;
        }
        return rc;
    }
    if((op>=PNNS_IN_TREE_PROBE&&op<=PNNS_IN_TREE_FINISH)||op==PNNS_IN_TREE_REOPEN){
        int rc=nest_inbound_tree(op,name,bytes,q->offset,q->bytes,digest);
        if(!rc&&op==PNNS_IN_TREE_READY)copy(q->data,digest,32);
        return rc;
    }
    if(op==PNNS_IN_PROBE){
        int rc=nest_journal_start(1,PNNJ_PROBE,name,1,bytes,1);q->verified=pnr_nest_journal.phase;return rc;
    }
    if(op==PNNS_IN_REOPEN){
        if(q->offset>1||q->bytes)return PNNEST_INVALID;
        int rc=nest_journal_start(1,PNNJ_PROBE,name,1,bytes,1);
        if(rc!=PNNEST_PENDING_DURABILITY)return rc?rc:PNNEST_CONFLICT;
        if(q->offset&&(rc=nest_restart_allowed()))return rc;
        rc=nest_source_open(name,bytes,0);
        if(rc==PNNEST_CONFLICT&&nest_source_hold.active){int closed=nest_source_close();if(closed)return closed;}
        return rc;
    }
    if(op==PNNS_IN_BEGIN){
        int rc=nest_source_open(name,bytes,0);
        if(rc){if(rc==PNNEST_CONFLICT&&nest_source_hold.active){int closed=nest_source_close();if(closed)return closed;}return rc;}
        rc=nest_journal_start(1,PNNJ_BEGIN,name,1,bytes,1);
        if(rc&&(rc==PNNEST_CONFLICT||rc==PNNEST_PENDING_DURABILITY||rc==PNNEST_NO_SPACE)){
            int closed=nest_source_close();if(closed)return closed;
        }
        return rc;
    }
    if(op==PNNS_IN_CANCEL){
        int rc=nest_source_hold.active?nest_source_close():0;if(rc)return rc;
        rc=nest_tree_release();if(rc)return rc;
        return pnr_nest_journal.active?pnnj31_cancel(&pnr_nest_journal):PNNEST_PENDING_DURABILITY;
    }
    if(bytes||q->offset||q->bytes||(!pnr_nest_journal.active&&op!=PNNS_IN_ADOPT&&op!=PNNS_IN_RESTART_READY)||pnr_nest_journal.direction!=1||
       !nest_source_hold.eof||!nest_equal(digest,nest_source_hold.digest,32))return PNNEST_INVALID;
    int rc=nest_source_identity();if(rc)return rc;
    if(op==PNNS_IN_ADOPT)return nest_journal_adopt_to(digest,3);
    if(op==PNNS_IN_RESTART_READY){rc=nest_restart_allowed();return rc?rc:nest_journal_adopt_to(digest,2);}
    if(op==PNNS_IN_READY)return pnnj31_phase(&pnr_nest_journal,2,digest);
    if(op==PNNS_IN_PUBLISHED)return pnnj31_phase(&pnr_nest_journal,3,digest);
    if(op!=PNNS_IN_REMOVE||pnr_nest_journal.phase<3||pnr_nest_journal.phase>4)return PNNEST_INVALID;
    /* This original descriptor has stayed live through every guest write,
     * target readback and both volume barriers. Close/unlink occur without
     * releasing the same exclusive namespace; a new mount never enters here. */
    rc=nest_source_close();if(rc)return rc;
    const struct pnns_api*a=pnns_cm31_api();
    int32_t v=a->unlink(nest_source_hold.native);
    if(v||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
    uint8_t attr=0;v=a->attributes(&attr,nest_source_hold.native);
    if(v!=PNNS_ABSENT||nest_lease(0,pnr_configuration.epoch))return PNNEST_IO;
    if(pnr_nest_journal.phase==3){rc=pnnj31_phase(&pnr_nest_journal,4,digest);if(rc)return rc;}
    return pnnj31_finish(&pnr_nest_journal);
}
#endif
static void nest_bind(void)
{
    const struct pnr_nest_authority *a=&pnr_nest_authority;
    if(a->magic!=PNR_NEST_AUTHORITY_MAGIC||a->version!=PNND_AUTHORITY_VERSION||
       a->epoch!=pnr_configuration.epoch||a->bytes!=sizeof(*a))return;
    if(!pnnest_rel31_cm_api()||!pnns_cm31_api())return;
    (void)pnnest_rel31_bind(&pnr_nest_source,pnnest_rel31_cm_api(),
        a->source_queue_native,a->epoch,nest_lease,0);
    (void)pnns_bind(&pnr_nest_destination,pnns_cm31_api(),
        a->source_queue_native,a->epoch,nest_lease,0);
}
static int nest_blocks_storage(uint32_t operation)
{
#if !defined(PNR_PHYSICAL31)
    (void)operation;
#endif
    return pnns_blocks_storage(&pnr_nest_destination)||
#if defined(PNR_PHYSICAL31)
        (operation==PNR_SHUTDOWN&&(nest_source_hold.active||nest_source_tree))||
        (pnr_nest_journal.api&&(pnr_nest_journal.writer>=0||pnr_nest_journal.reader>=0))||
#endif
        (pnr_nest_source.faulted&&pnr_nest_source.opened!=pnr_nest_source.closed);
}
static void nest_request(uint32_t op,void *payload)
{
    if(op==PNR_NDLESS_READ){
        struct pnnest_rel31_request *q=payload;q->returned=0;
        if(pnr_nest_authority.version!=PNND_AUTHORITY_VERSION||
           !pnr_nest_source.api){q->status=PNNEST_UNSUPPORTED;return;}
        if(pnr_nest_source.busy||pnr_nest_source.faulted||
           pnr_nest_source.opened!=pnr_nest_source.closed||
           pnns_blocks_storage(&pnr_nest_destination)||pnr_nest_destination.durable
#if defined(PNR_PHYSICAL31)
           ||nest_source_hold.active||nest_source_tree||pnr_nest_journal.active||
           (pnr_nest_journal.api&&(pnr_nest_journal.writer>=0||pnr_nest_journal.reader>=0))
#endif
           ){q->status=PNNEST_BUSY;return;}
        q->status=pnnest_rel31_resource_request(&pnr_nest_source,q);
    }else if(op==PNR_NEST_READ){
        struct pnnest_rel31_request *q=payload;
#if defined(PNR_PHYSICAL31)
        if(nest_source_hold.active){q->status=nest_source_read(q);
            if(q->status&&(q->status==PNNEST_IO||q->status==PNNEST_CORRUPT))pnr_nest_source.faulted=1;
        }else
#endif
        if(pnr_nest_source.api){q->returned=0;
#if defined(PNR_PHYSICAL31)
            if(pnr_nest_route&&!nest_target_read_allowed(q)){q->status=PNNEST_INVALID;return;}
#endif
            q->status=pnnest_rel31_request_root(&pnr_nest_source,q,
            pnr_nest_route?pnr_nest_authority.destination_docs_native:pnr_nest_authority.source_queue_native);}
        else {q->status=PNNEST_UNSUPPORTED;q->returned=0;}
    }else{
        struct pnns_request *q=payload;
#if defined(PNR_PHYSICAL31)
        if((q->operation>=PNNS_IN_BEGIN&&q->operation<=PNNS_IN_TREE_FINISH)||
           q->operation==PNNS_IN_REOPEN||q->operation==PNNS_IN_ADOPT||q->operation==PNNS_IN_RESTART_READY||
           q->operation==PNNS_TREE_INSPECT||q->operation==PNNS_IN_TREE_REOPEN||
           q->operation==PNNS_PENDING_INSPECT||q->operation==PNNS_PENDING_FINISH||
           q->operation==PNNS_SELECT_ROUTE||q->operation==PNNS_OUT_PROBE){
            q->status=nest_inbound(q);
            if(q->status==PNNEST_PENDING_DURABILITY)q->state=PNNS_PENDING;
            if(q->status==PNNEST_IO||q->status==PNNEST_CORRUPT)pnr_stats.fault=PNR_LOWER_FAULT;
        }else
#endif
        (void)pnns_request(&pnr_nest_destination,q);
    }
}
#endif
#if defined(PN_RESIDENT_COMPACT)
__attribute__((noinline)) static int32_t initialize(void)
#else
int32_t pnr_initialize(void)
#endif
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
        cfg.payload=pnr_configuration.payload_ptr; cfg.path=pnr_disk_path;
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
#if defined(PN_RESIDENT_COMPACT)
int32_t pnr_initialize(void){return initialize();}
#endif
#if defined(PN_RESIDENT_COMPACT)
/* Preserve the public ARM entry while the portable dispatcher uses Thumb-1.
 * No CPSR/CP15 or native instruction is moved into this C-only body. */
__attribute__((noinline)) static int32_t service_entry(struct pnr_request *request)
#else
int32_t pnr_service_entry(struct pnr_request *request)
#endif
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
    } else if(r.op==PNR_NEST_READ||r.op==PNR_NEST_DESTINATION||r.op==PNR_NDLESS_READ){
        uint32_t bytes=r.op==PNR_NEST_DESTINATION?sizeof(struct pnns_request):sizeof(struct pnnest_rel31_request);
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
            if((r.op==PNR_WRITE||r.op==PNR_SYNC||r.op==PNR_SHUTDOWN)&&nest_blocks_storage(r.op))
                result=PNNEST_BUSY;
            else if(r.op==PNR_NEST_READ||r.op==PNR_NEST_DESTINATION||r.op==PNR_NDLESS_READ){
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

#if defined(PN_RESIDENT_COMPACT)
int32_t pnr_service_entry(struct pnr_request*request){return service_entry(request);}
#endif
