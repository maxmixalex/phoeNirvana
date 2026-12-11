/* Native ABI fixture. No firmware, model, filesystem or reset is executed. */
#include "native_return.h"
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

struct fixture {
    struct pnret_receipt r;
    int calls[12], count, fail, cancel, reenter;
    uint32_t proof;
    jmp_buf restarted;
};
static const struct pnret_ops ops;
static int call(struct fixture *f,int stage) {
    assert(f->count<12); f->calls[f->count++]=stage;
    assert(f->r.state==(uint32_t)stage);
    if(f->reenter) assert(pnret_request(&f->r,&ops,f)==PNRET_BUSY);
    return f->fail==stage?-39:0;
}
static int32_t confirm(void *p) {
    struct fixture *f=p; if(call(f,PNRET_CONFIRMING))return -39;
    return f->cancel==PNRET_CONFIRMING?0:1;
}
static int32_t documents(void *p) {
    struct fixture *f=p; if(call(f,PNRET_DOCUMENTS))return -39;
    return f->cancel==PNRET_DOCUMENTS?1:0;
}
#define STEP(name,stage) static int32_t name(void *p) { return call(p,stage); }
STEP(quiesce,PNRET_QUIESCING)
STEP(drain,PNRET_DRAINING)
STEP(sync_inner,PNRET_INNER_SYNC)
STEP(unmount_inner,PNRET_INNER_UNMOUNT)
STEP(close_outer,PNRET_OUTER_CLOSE)
static uint32_t verify(void *p) {
    struct fixture *f=p; assert(!call(f,PNRET_VERIFYING)); return f->proof;
}
static void restart(void *p) {
    struct fixture *f=p; (void)call(f,PNRET_RESTARTING);
    if(f->fail!=PNRET_RESTARTING)longjmp(f->restarted,1);
}
static const struct pnret_ops ops={confirm,documents,quiesce,drain,sync_inner,
    unmount_inner,close_outer,verify,restart};
static void init(struct fixture *f) {
    memset(f,0,sizeof(*f)); f->proof=PNRET_REQUIRED_PROOF;
    assert(pnret_initialize(&f->r)==0);
    assert(pnret_initialize(&f->r)==PNRET_INVALID);
}
static void order(const struct fixture *f,int end) {
    assert(f->count==end);
    for(int i=0;i<end;++i)assert(f->calls[i]==i+1);
}
int main(void) {
    struct fixture f; unsigned cases=0;
    init(&f); f.reenter=1;
    if(!setjmp(f.restarted)) { pnret_request(&f.r,&ops,&f);assert(0); }
    order(&f,PNRET_RESTARTING);
    assert(f.r.state==PNRET_RESTARTING && f.r.proof==PNRET_REQUIRED_PROOF &&
           f.r.restart_calls==1 && f.r.attempt==1);
    assert(pnret_request(&f.r,&ops,&f)==PNRET_BUSY); ++cases;

    for(int stage=PNRET_CONFIRMING;stage<=PNRET_OUTER_CLOSE;++stage) {
        init(&f);f.fail=stage;f.reenter=1;
        assert(pnret_request(&f.r,&ops,&f)<0);order(&f,stage);
        assert(f.r.native_result==-39 && f.r.failed_stage==(uint32_t)stage && !f.r.restart_calls);
        if(stage>=PNRET_QUIESCING) {
            assert(f.r.state==PNRET_BLOCKED);
            assert(pnret_request(&f.r,&ops,&f)==PNRET_BUSY);order(&f,stage);
            assert(pnret_initialize(&f.r)==PNRET_INVALID);
        } else assert(f.r.state==PNRET_IDLE);
        ++cases;
    }
    for(int stage=PNRET_CONFIRMING;stage<=PNRET_DOCUMENTS;++stage) {
        init(&f);f.cancel=stage;
        assert(pnret_request(&f.r,&ops,&f)==PNRET_CANCELLED);order(&f,stage);
        assert(f.r.state==PNRET_IDLE && !f.r.restart_calls);
        f.count=0;f.cancel=PNRET_CONFIRMING;
        assert(pnret_request(&f.r,&ops,&f)==PNRET_CANCELLED);
        assert(f.r.attempt==2);order(&f,1);++cases;
    }
    /* Each final prerequisite is independently required. A reserved bit is
     * also refused; an ABI mismatch cannot accidentally satisfy the mask. */
    for(unsigned bit=0;bit<8;++bit) {
        init(&f);f.proof^=1u<<bit;
        assert(pnret_request(&f.r,&ops,&f)==PNRET_VERIFY_FAILED);
        assert(f.r.state==PNRET_BLOCKED && !f.r.restart_calls);
        order(&f,PNRET_VERIFYING);++cases;
    }
    init(&f);f.fail=PNRET_RESTARTING;
    assert(pnret_request(&f.r,&ops,&f)==PNRET_RESTART_RETURNED);
    assert(f.r.state==PNRET_BLOCKED && f.r.restart_calls==1);
    assert(pnret_request(&f.r,&ops,&f)==PNRET_BUSY);++cases;
    init(&f);f.r.attempt=UINT32_MAX;
    assert(pnret_request(&f.r,&ops,&f)==PNRET_EXHAUSTED && !f.count);++cases;
    init(&f);struct pnret_ops missing=ops;missing.outer_close=0;
    assert(pnret_request(&f.r,&missing,&f)==PNRET_INVALID && !f.count);
    assert(pnret_request(0,&ops,&f)==PNRET_INVALID);
    f.r.magic^=1;assert(pnret_request(&f.r,&ops,&f)==PNRET_INVALID && !f.count);++cases;
    printf("{\"status\":\"PASS\",\"cases\":%u,\"native_OS_executed\":false,\"restart_executed\":false}\n",cases);
    return 0;
}
