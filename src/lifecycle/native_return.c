/* SPDX-License-Identifier: MIT */
#include "native_return.h"

static int valid(const struct pnret_receipt *r) {
    return r && r->magic==PNRET_MAGIC && r->version==1;
}

int32_t pnret_initialize(struct pnret_receipt *r) {
    if(!r || r->magic || r->version || r->attempt || r->state ||
       r->failed_stage || r->result || r->native_result ||
       r->completed_stages || r->proof || r->restart_calls) return PNRET_INVALID;
    r->magic=PNRET_MAGIC; r->version=1; return PNRET_OK;
}

static int32_t stop(struct pnret_receipt *r,int32_t result,int32_t native,int blocked) {
    r->failed_stage=r->state; r->native_result=native; r->result=result;
    r->state=blocked?PNRET_BLOCKED:PNRET_IDLE; return result;
}

static void next(struct pnret_receipt *r,uint32_t state) {
    r->completed_stages|=1u<<r->state; r->state=state;
}

int32_t pnret_request(struct pnret_receipt *r,const struct pnret_ops *ops,void *owner) {
    int32_t status;
    if(!valid(r) || !ops || !ops->confirm || !ops->documents || !ops->quiesce ||
       !ops->drain || !ops->inner_sync || !ops->inner_unmount || !ops->outer_close ||
       !ops->verify || !ops->restart) return PNRET_INVALID;
    if(r->state!=PNRET_IDLE) return PNRET_BUSY;
    if(r->attempt==UINT32_MAX) return PNRET_EXHAUSTED;
    ++r->attempt; r->completed_stages=0; r->proof=0;
    r->failed_stage=0; r->result=0; r->native_result=0;
    r->state=PNRET_CONFIRMING;
    status=ops->confirm(owner);
    if(status!=1) return stop(r,status==0?PNRET_CANCELLED:PNRET_CONFIRM_FAILED,status,0);
    next(r,PNRET_DOCUMENTS);
    status=ops->documents(owner);
    if(status) return stop(r,status==1?PNRET_CANCELLED:PNRET_DOCUMENT_FAILED,status,0);
    next(r,PNRET_QUIESCING);
    status=ops->quiesce(owner);
    if(status) return stop(r,PNRET_QUIESCE_FAILED,status,1);
    next(r,PNRET_DRAINING);
    status=ops->drain(owner);
    if(status) return stop(r,PNRET_DRAIN_FAILED,status,1);
    next(r,PNRET_INNER_SYNC);
    status=ops->inner_sync(owner);
    if(status) return stop(r,PNRET_INNER_SYNC_FAILED,status,1);
    next(r,PNRET_INNER_UNMOUNT);
    status=ops->inner_unmount(owner);
    if(status) return stop(r,PNRET_INNER_UNMOUNT_FAILED,status,1);
    next(r,PNRET_OUTER_CLOSE);
    status=ops->outer_close(owner);
    if(status) return stop(r,PNRET_OUTER_CLOSE_FAILED,status,1);
    next(r,PNRET_VERIFYING);
    r->proof=ops->verify(owner);
    if(r->proof!=PNRET_REQUIRED_PROOF) return stop(r,PNRET_VERIFY_FAILED,0,1);
    next(r,PNRET_RESTARTING);
    ++r->restart_calls;
    ops->restart(owner);
    return stop(r,PNRET_RESTART_RETURNED,0,1);
}
