/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_flush.h"
static int32_t failed(struct pnst_rel31_flush *f,int32_t error,int32_t result)
{ f->last_error=error;f->last_native_result=result;f->active=0;return -1; }
static int32_t check(struct pnst_rel31_flush *f,uint32_t epoch,int32_t *fd,int32_t original)
{
    if(!f->active || f->epoch!=epoch || *fd!=original) return failed(f,PNST_STATE,-1);
    int32_t result=f->lease(f->lease_owner,epoch);
    if(result) return failed(f,PNST_STATE,result);
    if(!f->active || f->epoch!=epoch || *fd!=original) return failed(f,PNST_STATE,-1);
    return 0;
}
void pnst_rel31_flush_revoke(struct pnst_rel31_flush *f) { if(f) f->active=0; }
uint32_t pnst_rel31_flush_bytes(void) { return (uint32_t)sizeof(struct pnst_rel31_flush); }
int32_t pnst_rel31_flush_configure(struct pnst_rel31_flush *f,
    int32_t (*qualified_flush)(int32_t),uint32_t epoch,
    pnst_rel31_lease_fn lease,void *lease_owner,int32_t (*lower_sync)(void *),void *lower_owner)
{
    if(!f || !qualified_flush || !epoch || !lease || !lower_sync) return PNST_INVALID;
    if(f->active || (f->epoch && epoch<=f->epoch)) return PNST_STATE;
    if(lease(lease_owner,epoch)) return PNST_STATE;
    f->qualified_flush=qualified_flush;f->lower_sync=lower_sync;f->lower_owner=lower_owner;
    f->lease=lease;f->lease_owner=lease_owner;f->epoch=epoch;f->phase=PNST_REL31_FLUSH_IDLE;
    f->commits=0;f->last_error=0;f->last_native_result=0;f->active=1;return PNST_OK;
}
int32_t pnst_rel31_flush_commit(void *opaque,int32_t *fd)
{
    struct pnst_rel31_flush *f=opaque;
    uintptr_t p=(uintptr_t)fd,base=(uintptr_t)f;
    if(!f || !fd || p>UINTPTR_MAX-sizeof(*fd) ||
       (p<base+sizeof(*f) && p+sizeof(*fd)>base) ||
       !f->active || f->phase!=PNST_REL31_FLUSH_IDLE || *fd<0) return -1;
    uint32_t epoch=f->epoch;int32_t old=*fd,result;
    if(check(f,epoch,fd,old)) return -1;
    f->phase=PNST_REL31_FILE_FLUSH;
    result=f->qualified_flush(old);
    if(result) return failed(f,PNST_IO,result);
    if(check(f,epoch,fd,old)) return -1;
    f->phase=PNST_REL31_FLUSH_LOWER;
    result=f->lower_sync(f->lower_owner);
    if(result) return failed(f,PNST_IO,result);
    if(check(f,epoch,fd,old)) return -1;
    f->phase=PNST_REL31_FLUSH_IDLE;
    if(f->commits!=UINT32_MAX) ++f->commits;
    return 0;
}
