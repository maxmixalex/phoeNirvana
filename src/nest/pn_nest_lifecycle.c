/* SPDX-License-Identifier: MIT */
#include "pn_nest_lifecycle.h"

int pnnest_queue_run(struct pnnest_queue *q,uint32_t direction,struct pnnest_queue_report *r) {
    uint64_t cursor=0;int status=0;
    if(!q||!q->next||!q->context||!q->io||!r||
       (direction!=PNNEST_INBOUND&&direction!=PNNEST_OUTBOUND))return PNNEST_INVALID;
    r->visited=r->copied=r->moved=r->pending=r->conflicts=0;r->result=0;
    r->last_path[0]=0;
    while(r->visited<PNNEST_QUEUE_BUDGET) {
        uint64_t before=cursor;
        int rc=q->next(q->owner,direction,&cursor,r->last_path,sizeof(r->last_path));
        if(rc==PNNEST_ABSENT){r->result=status;return status;}
        if(rc){r->result=rc;return rc;}
        if(cursor==before||!pnnest_path_valid(r->last_path)) {
            r->result=PNNEST_INVALID;return r->result;
        }
        ++r->visited;
        rc=pnnest_transfer(q->context,q->io,q->owner,direction,r->last_path);
        if(!rc){++r->moved;++r->copied;}
        else if(rc==PNNEST_PENDING_DURABILITY){++r->pending;++r->copied;status=rc;}
        else if(rc==PNNEST_CONFLICT){++r->conflicts;if(!status)status=rc;}
        else if(rc!=PNNEST_ABSENT){r->result=rc;return rc;}
    }
    /* The fixed budget bounds foreground work. A new lifecycle/user retry
     * gets a fresh scan and already completed files do not write again. */
    r->result=PNNEST_LIMIT;return r->result;
}
int pnnest_after_mount(struct pnnest_queue *q,struct pnnest_queue_report *r) {
    return pnnest_queue_run(q,PNNEST_INBOUND,r);
}
static int32_t confirm(void *v) {
    struct pnnest_return *r=v;return r->original->confirm(r->original_owner);
}
static int32_t documents(void *v) {
    struct pnnest_return *r=v;
    int32_t rc=r->original->documents(r->original_owner);if(rc)return rc;
    rc=pnnest_queue_run(r->queue,PNNEST_OUTBOUND,&r->nest_report);
    if(rc==PNNEST_PENDING_DURABILITY||rc==PNNEST_CONFLICT||rc==PNNEST_LIMIT)return 0;
    /* pnret documents ABI uses positive 1 for Cancel, negative for errors. */
    return rc>0?PNRET_DOCUMENT_FAILED:rc;
}
#define FORWARD(name) static int32_t name(void *v) { \
    struct pnnest_return *r=v;return r->original->name(r->original_owner); }
FORWARD(quiesce)
FORWARD(drain)
FORWARD(inner_sync)
FORWARD(inner_unmount)
FORWARD(outer_close)
static uint32_t verify(void *v) {
    struct pnnest_return *r=v;return r->original->verify(r->original_owner);
}
static void restart(void *v) {
    struct pnnest_return *r=v;r->original->restart(r->original_owner);
}
int32_t pnnest_return_request(struct pnret_receipt *receipt,struct pnnest_return *r) {
    static const struct pnret_ops wrapped={confirm,documents,quiesce,drain,
        inner_sync,inner_unmount,outer_close,verify,restart};
    const struct pnret_ops *o;
    if(!r||!r->queue||!(o=r->original)||!o->confirm||!o->documents||!o->quiesce||
       !o->drain||!o->inner_sync||!o->inner_unmount||!o->outer_close||!o->verify||!o->restart)return PNRET_INVALID;
    int32_t rc=pnret_request(receipt,&wrapped,r);
    if(rc==PNRET_DOCUMENT_FAILED&&r->queue->context&&r->queue->context->faulted)
        receipt->state=PNRET_BLOCKED;
    return rc;
}
