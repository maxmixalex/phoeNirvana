/* SPDX-License-Identifier: MIT */
#include "pn_nest_commit31.h"
#include "pn_nest.h"
#include "../resident/resident_physical31.h"
#include "../resident/resident_stock31_platform.h"
#include "../stock_container/pnst_rel31_flush.h"
#define FN(type,address) ((type)(uintptr_t)(address))
static int private_object(uint32_t p,uint32_t bytes) {
    return !(p&3u)&&p>=0x11000000u&&p<=0x110fb000u-bytes;
}
static int stop(struct pnnest_commit31_receipt *r,int rc) {
    r->state=3;r->result=rc;return rc;
}
static int resolve(int32_t fd,uint32_t *file,uint32_t *context,uint32_t *flags) {
    int32_t rc=FN(int32_t (*)(uint16_t,uint32_t *,uint32_t *),PNR31_REL_RESOLVE)
        ((uint16_t)fd,file,context);
    if(rc)return PNNEST_IO;
    if(!private_object(*context,0x224u))return PNNEST_CORRUPT;
    int valid=private_object(*file,2);
    if(valid)*flags=*(const uint16_t *)(uintptr_t)*file;
    /* As in the qualified physical wrapper, pair the valid acquired context
     * even when the file result is invalid. Never release an unknown pointer. */
    rc=FN(int32_t (*)(uint32_t),PNR31_REL_RELEASE)(*context);
    return rc!=1?PNNEST_IO:valid?0:PNNEST_CORRUPT;
}
int pnnest_commit31_identity(int32_t fd,uint32_t identity[3]){
    if(fd<0||(uint32_t)fd>65535u||!identity)return PNNEST_INVALID;
    if(FN(int32_t (*)(void),PNR31_REL_READY)())return PNNEST_IO;
    return resolve(fd,identity,identity+1,identity+2);
}
int pnnest_commit31_file(struct pnnest_commit31_receipt *r,int32_t fd,int32_t anchor,
    uint32_t epoch,int32_t (*lease)(void *,uint32_t),void *owner) {
    if(!r||r->state||fd<0||anchor<0||fd==anchor||
       (uint32_t)fd>65535u||(uint32_t)anchor>65535u||!epoch||!lease)return PNNEST_INVALID;
    r->state=1;r->epoch=epoch;r->descriptor=(uint32_t)fd;r->anchor_descriptor=(uint32_t)anchor;
    if(lease(owner,epoch))return stop(r,PNNEST_BUSY);
    if(FN(int32_t (*)(void),PNR31_REL_READY)())return stop(r,PNNEST_IO);
    uint32_t context=0,flags=0;
    int rc=resolve(anchor,&r->anchor_file,&context,&flags);
    if(rc)return stop(r,rc);
    r->context=context;
    if(lease(owner,epoch))return stop(r,PNNEST_BUSY);
    rc=resolve(fd,&r->file,&context,&r->file_flags);
    if(rc)return stop(r,rc);
    if(context!=r->context||!(r->file_flags&4u)||r->file==r->anchor_file)
        return stop(r,PNNEST_CONFLICT);
    r->policy=*(const uint16_t *)(uintptr_t)(context+12u);
    if(r->policy!=0xfa7u||lease(owner,epoch))return stop(r,PNNEST_BUSY);
    r->flush_before=pnr_physical31_flush_stats.flushes;
    r->completion_before=pnr_physical31_stats.syncs;
    struct pnst_rel31_flush flush={0};
    rc=pnst_rel31_flush_configure(&flush,pnr_physical31_flush_file,epoch,
        lease,owner,pnr_physical31_complete,0);
    if(rc)return stop(r,PNNEST_IO);
    int32_t retained=fd;
    rc=pnst_rel31_flush_commit(&flush,&retained);
    r->flush_after=pnr_physical31_flush_stats.flushes;
    r->completion_after=pnr_physical31_stats.syncs;
    r->controller=pnr_physical31_last_controller;r->nand=pnr_physical31_last_nand;
    if(rc||retained!=fd||pnr_physical31_flush_stats.context!=r->context||
       pnr_physical31_flush_stats.flags!=r->policy||
       pnr_physical31_flush_stats.file_flags!=r->file_flags||
       (r->flush_before!=UINT32_MAX&&r->flush_after!=r->flush_before+1)||
       r->completion_after!=r->completion_before+1||
       !(r->controller&0x20u)||(r->nand&0xc1u)!=0x40u||lease(owner,epoch))
        return stop(r,PNNEST_IO);
    uint32_t observed=0;
    rc=resolve(fd,&observed,&context,&flags);
    if(rc||observed!=r->file||context!=r->context||flags!=r->file_flags||lease(owner,epoch))
        return stop(r,rc?rc:PNNEST_CONFLICT);
    rc=resolve(anchor,&observed,&context,&flags);
    if(rc||observed!=r->anchor_file||context!=r->context||lease(owner,epoch))
        return stop(r,rc?rc:PNNEST_CONFLICT);
    r->state=2;r->result=0;return 0;
}

int pnnest_commit31_volume(struct pnnest_commit31_receipt*r,int32_t fd,int32_t anchor,
    uint32_t epoch,int32_t(*lease)(void*,uint32_t),void*owner){
#if PNR_STOCK31_SELECTION != 0x102dc6b0u
    (void)r;(void)fd;(void)anchor;(void)epoch;(void)lease;(void)owner;return PNNEST_UNSUPPORTED;
#else
    if(!r||r->state||fd<0||anchor<0||fd==anchor||(uint32_t)fd>65535u||
       (uint32_t)anchor>65535u||!epoch||!lease)return PNNEST_INVALID;
    r->state=1;r->epoch=epoch;r->descriptor=(uint32_t)fd;r->anchor_descriptor=(uint32_t)anchor;
    if(lease(owner,epoch))return stop(r,PNNEST_BUSY);
    if(FN(int32_t(*)(void),PNR31_REL_READY)())return stop(r,PNNEST_IO);
    uint32_t context,flags;int rc=resolve(anchor,&r->anchor_file,&context,&flags);if(rc)return stop(r,rc);
    r->context=context;
    if(lease(owner,epoch))return stop(r,PNNEST_BUSY);
    rc=resolve(fd,&r->file,&context,&r->file_flags);if(rc)return stop(r,rc);
    if(context!=r->context||r->file==r->anchor_file)return stop(r,PNNEST_CONFLICT);
    r->policy=*(const uint16_t*)(uintptr_t)(context+12u);
    if(r->policy!=0xfa7u||lease(owner,epoch))return stop(r,PNNEST_BUSY);
    /* Acquire the same original context lock that the public flush uses.
     * The full-volume helper is also the original unmount commit path; mask0
     * cannot silently skip metadata. Do NOT alter file flags or native policy,
     * close a foreign descriptor, detach, or unmount the current volume. */
    uint32_t file=0,held_context=0;
    rc=FN(int32_t(*)(uint16_t,uint32_t*,uint32_t*),PNR31_REL_RESOLVE)((uint16_t)fd,&file,&held_context);
    if(rc)return stop(r,PNNEST_IO);
    if(!private_object(held_context,0x224u))return stop(r,PNNEST_CORRUPT);
    int result=0;
    if(held_context!=r->context||file!=r->file||*(const uint16_t*)(uintptr_t)(held_context+12u)!=r->policy)
        result=PNNEST_CONFLICT;
    else if(lease(owner,epoch))result=PNNEST_BUSY;
    else if(FN(int32_t(*)(uint32_t,uint32_t),0x10399f98u)(held_context,0))result=PNNEST_IO;
    rc=FN(int32_t(*)(uint32_t),PNR31_REL_RELEASE)(held_context);
    if(rc!=1)return stop(r,PNNEST_IO);
    if(result||lease(owner,epoch))return stop(r,result?result:PNNEST_BUSY);
    r->flush_before=r->flush_after=pnr_physical31_flush_stats.flushes;
    r->completion_before=pnr_physical31_stats.syncs;
    rc=pnr_physical31_complete(0);r->completion_after=pnr_physical31_stats.syncs;
    r->controller=pnr_physical31_last_controller;r->nand=pnr_physical31_last_nand;
    if(rc||r->completion_after!=r->completion_before+1||!(r->controller&0x20u)||
       (r->nand&0xc1u)!=0x40u||lease(owner,epoch))return stop(r,PNNEST_IO);
    uint32_t observed;
    rc=resolve(fd,&observed,&context,&flags);
    if(rc||observed!=r->file||context!=r->context||flags!=r->file_flags||lease(owner,epoch))return stop(r,rc?rc:PNNEST_CONFLICT);
    rc=resolve(anchor,&observed,&context,&flags);
    if(rc||observed!=r->anchor_file||context!=r->context||lease(owner,epoch))return stop(r,rc?rc:PNNEST_CONFLICT);
    r->state=2;r->result=0;return 0;
#endif
}
