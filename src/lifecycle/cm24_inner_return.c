/* SPDX-License-Identifier: MIT
 * Exact CM24 inner filesystem teardown candidate. Ordinary-model observation
 * is required before enabling this as a complete return backend.
 */
#include "cm24_inner_return.h"
#ifdef PN_NEST_RUNTIME
#include "pn_nest_native_cm24.h"
#include "pn_nest.h"
#endif
#define FN(type,address) ((type)(uintptr_t)(address))
#define VFS 0x114ccaf8u
#define MOUNTS 0x114cc7d8u
#define DEVICES 0x114cb478u
#define MAGIC 0x34524950u
#define A_OPS 0x114cc29cu
#define ZIP_OPS 0x114cc324u
#define LOG_OPS 0x114cc3acu
#define DAF_OPS 0x114cc434u
#ifndef PNRET_OUTER_RETURN
#define PNRET_OUTER_RETURN 0
#endif

__attribute__((used,section(".rodata.variant")))
const uint32_t pnret_cm24_outer_enabled=PNRET_OUTER_RETURN;

struct pnret_cm24_inner_receipt pnret_cm24_inner_receipt;
static uint32_t word(uint32_t a){return *(volatile uint32_t *)(uintptr_t)a;}
static uint16_t half(uint32_t a){return *(volatile uint16_t *)(uintptr_t)a;}
static uint8_t byte(uint32_t a){return *(volatile uint8_t *)(uintptr_t)a;}
static void put(uint32_t a,uint32_t v){*(volatile uint32_t *)(uintptr_t)a=v;}
static int ram(uint32_t a,uint32_t n){return !(a&3u)&&a>=0x10000000u&&a<=0x12000000u-n;}
static int slot(uint32_t a,uint32_t base,uint32_t step,uint32_t count){
    for(uint32_t i=0;i<count;i++,base+=step)if(a==base)return 1;
    return 0;
}
static int sem_idle(uint32_t i){uint32_t a=VFS+40*i;return word(a+12)==0x53454d41u&&word(a+24)==1&&!word(a+32)&&!word(a+36);}
static int vfs_idle(void){for(uint32_t i=0;i<8;i++)if(!sem_idle(i))return 0;return 1;}
static int32_t call_result(struct pnret_cm24_inner_receipt *r,int32_t result){r->native_status=result;return result?PNINNER_NATIVE:0;}
static int32_t lock(struct pnret_cm24_inner_receipt *r,uint32_t i){
    if(!sem_idle(i))return PNINNER_LOCK;
    /* Explicit no-wait obtain, unlike the original VFS wrapper's infinite
     * timeout. A busy lock cannot suspend and let another writer run. */
    return call_result(r,FN(int32_t (*)(uint32_t,uint32_t),0x103a7aac)(VFS+40*i,0));
}
static int32_t unlock(struct pnret_cm24_inner_receipt *r,uint32_t i){
    int32_t result=FN(int32_t (*)(uint32_t),0x103a7964)(VFS+40*i);
    if(result||!sem_idle(i)){r->native_status=result;r->release_fault=1;return PNINNER_RELEASE;}
    return 0;
}
static int context(struct pnret_cm24_inner_receipt *r){
    uint32_t cpsr;__asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    return r&&r->magic==MAGIC&&r->task&&word(0x1149a060)==r->task&&word(0x1149a068)==r->task&&
        ((cpsr&31u)==0x13u||(cpsr&31u)==0x1fu)&&!(cpsr&0xc0u)&&!byte(r->task+0x1b)&&
        word(0x113d6670)==1&&!(word(0x1147fa58)&1u)&&byte(0x114aeca8)==7&&
        r->logger.state==2&&!r->logger.result&&!pnlog_cm24_closes.sticky_error;
}
static int32_t failed(struct pnret_cm24_inner_receipt *r,int32_t error){r->result=error;r->stage|=0x80000000u;return error;}

int32_t pnret_cm24_inner_quiesce(struct pnret_cm24_inner_receipt *r){
    if(!r||r->magic||r->stage)return PNINNER_CONTEXT;
    r->magic=MAGIC;r->stage=1;
    if(FN(uint32_t (*)(void),0x1004b704)())return failed(r,PNINNER_FILES);
    int32_t result=pnlog_cm24_pause(&r->logger);
    if(result)return failed(r,result);
    r->task=r->logger.task;
    result=pnns_cm24_acquire(&r->lease);
    if(result)return failed(r,result);
    if(!context(r))return failed(r,PNINNER_CONTEXT);
#ifdef PN_NEST_RUNTIME
    result=pnnest_cm24_before_return(&r->lease);
    if(result!=PNNEST_OK&&result!=PNNEST_ABSENT&&result!=PNNEST_PENDING_DURABILITY&&
       result!=PNNEST_CONFLICT&&result!=PNNEST_LIMIT)return failed(r,result);
#endif
    r->stage=2;return 0;
}

int32_t pnret_cm24_inner_sync(struct pnret_cm24_inner_receipt *r){
    if(!context(r)||r->stage!=2||!r->lease.active)return PNINNER_CONTEXT;
    int32_t result=pnfs_cm24_sync(&r->sync);
    if(result)return failed(r,result);
    r->stage=3;return 0;
}

/* Native ZIP/LOG unmounts ignore some heap-release returns. These adapters
 * preserve their sequence but stop at the first actual error. No freed object
 * is retried. The ZIP archive free API is void and has no success status. */
static int32_t driver_unmount(struct pnret_cm24_inner_receipt *r,uint32_t ops,uint16_t h){
    if(ops!=ZIP_OPS&&ops!=LOG_OPS)
        return call_result(r,FN(int32_t (*)(uint16_t),word(ops+8))(h));
    uint32_t object=0;int32_t result=FN(int32_t (*)(uint16_t,uint32_t *),0x10496010)(h,&object);
    if(result)return call_result(r,result);
    if(!ram(object,ops==ZIP_OPS?0x28:0x10))return PNINNER_IDENTITY;
    if(ops==ZIP_OPS)FN(void (*)(uint32_t),0x100fd99c)(word(object+0x1c));
    uint32_t offset=ops==ZIP_OPS?0x24:0xc;
    if(word(object+offset)){
        result=FN(int32_t (*)(uint32_t),0x103a8eec)(word(object+offset));
        if(result)return call_result(r,result);
        put(object+offset,0);
    }
    put(object,0);*(volatile uint16_t *)(uintptr_t)(object+4)=0;
    result=FN(int32_t (*)(uint32_t),0x103a8eec)(object);
    if(result)return call_result(r,result);
    return call_result(r,FN(int32_t (*)(uint16_t,uint32_t),0x1049607c)(h,0));
}

/* 10499a70 drops the array deallocation result and only retains the last
 * callback error. Preserve its exact 64-slot ownership model while checking
 * every release. A missing array has no allocation to release. The REL CWD
 * callback also discards its allocator result; expand that two-call adapter. */
static int32_t clear_users(struct pnret_cm24_inner_receipt *r,uint16_t h,uint32_t ops){
    uint32_t d=0;int32_t result=FN(int32_t (*)(uint16_t,uint32_t *),0x104960e4)(h,&d);
    if(result)return call_result(r,result);
    if(h>=40||d!=0x114cbb58u+36u*h)return PNINNER_IDENTITY;
    uint32_t array=word(d+8);if(!array)return 0;
    if(!ram(array,256))return PNINNER_IDENTITY;
    for(uint32_t i=0;i<64;i++)if(word(array+4*i)){
        if(ops==A_OPS){
            result=FN(int32_t (*)(void),0x104cfe50)();
            if(!result)result=FN(int32_t (*)(uint32_t),0x104e8590)(word(array+4*i));
        }else result=FN(int32_t (*)(uint16_t,uint32_t),word(ops+0x64))(h,word(array+4*i));
        if(result)return call_result(r,result);
        put(array+4*i,0);
    }
    result=FN(int32_t (*)(uint32_t),0x103a8eec)(array);if(result)return call_result(r,result);
    result=lock(r,5);if(result)return result;
    put(d+8,0);return unlock(r,5);
}

static int32_t unmount(struct pnret_cm24_inner_receipt *r,char letter,uint32_t expected_ops){
    if(!context(r)||!vfs_idle())return PNINNER_CONTEXT;
    uint32_t m=FN(uint32_t (*)(int32_t),0x1049abe8)(letter-'A');
    if(!m)return 0; /* An absent optional resource mount needs no operation. */
    if(!slot(m,MOUNTS,40,20)||word(m)!=expected_ops||
       word(m+12)!=1||word(m+16)!=1||half(m+20)!=(uint32_t)(letter-'A'))return PNINNER_IDENTITY;
    uint32_t device=word(m+8),driver=word(m+4);uint16_t h=half(m+22);
    if(!ram(device,44)||!ram(driver,16)||!word(device+28)||!word(driver+12))return PNINNER_IDENTITY;
    r->last_object=m;int32_t result=lock(r,2);if(result)return result;
    result=driver_unmount(r,expected_ops,h);if(result)goto release;
    put(m+28,0);
    result=lock(r,3);if(result)goto release;
    put(device+28,word(device+28)-1);
    result=unlock(r,3);if(result)goto release;
    result=lock(r,1);if(result)goto release;
    put(driver+12,word(driver+12)-1);
    result=unlock(r,1);if(result)goto release;
    result=clear_users(r,h,expected_ops);if(result)goto release;
    put(m+16,0);put(m+12,word(m+12)&~1u);
release:
    if(unlock(r,2))return PNINNER_RELEASE;
    if(result)return result;
    result=call_result(r,FN(int32_t (*)(uint32_t,uint32_t,uint32_t),0x103a3948)(0x114cb454,8,0));
    if(result||!vfs_idle())return result?result:PNINNER_RELEASE;
    if(FN(uint32_t (*)(int32_t),0x1049abe8)(letter-'A'))return PNINNER_IDENTITY;
    r->unmounted|=1u<<(letter-'A');return 0;
}

static int32_t device_close(struct pnret_cm24_inner_receipt *r,uint32_t d,uint16_t h){
    uint32_t close=word(d+4);
    if(close!=0x100821f8u&&close!=0x100812f8u)
        return call_result(r,FN(int32_t (*)(uint16_t),0x104958cc)(h));
    uint32_t object=0;int32_t result=FN(int32_t (*)(uint16_t,uint32_t *,uint32_t),0x10496140)(h,&object,0);
    if(result)return call_result(r,result);
    if(!ram(object,close==0x100821f8u?0x10c:0x428))return PNINNER_IDENTITY;
    if(close==0x100821f8u&&!byte(object)){
        result=FN(int32_t (*)(uint32_t),0x1042403c)(word(object+0x108));
        if(result)return call_result(r,result);
    }
    if(close==0x100812f8u&&word(object+0x424)){
        result=FN(int32_t (*)(uint32_t),0x103a8eec)(word(object+0x424));
        if(result)return call_result(r,result);
    }
    return call_result(r,FN(int32_t (*)(uint32_t),0x103a8eec)(object));
}

static int32_t remove_device(struct pnret_cm24_inner_receipt *r,const char *name,uint32_t expected_close,uint32_t bit){
    if(!context(r)||!vfs_idle())return PNINNER_CONTEXT;
    int32_t result=lock(r,3);if(result)return result;
    uint32_t d=0;
    result=call_result(r,FN(int32_t (*)(const char *,uint32_t *),0x10495abc)(name,&d));
    if(result)goto release;
    if(!slot(d,DEVICES,44,40)||word(d+24)!=1||word(d+28)||word(d+4)!=expected_close){result=PNINNER_IDENTITY;goto release;}
    r->last_object=d;
    result=device_close(r,d,half(d+20));if(result)goto release;
    result=call_result(r,FN(int32_t (*)(uint32_t),0x10495a54)(d));
release:
    if(unlock(r,3))return PNINNER_RELEASE;
    if(result)return result;
    result=call_result(r,FN(int32_t (*)(uint32_t,uint32_t,uint32_t),0x103a3948)(0x114cb454,2,0));
    if(result||!vfs_idle()||word(d+24)||word(d+28))return result?result:PNINNER_IDENTITY;
    r->removed|=bit;return 0;
}

int32_t pnret_cm24_inner_detach(struct pnret_cm24_inner_receipt *r){
    if(!context(r)||r->stage!=3||!r->lease.active)return PNINNER_CONTEXT;
    int32_t result=pnns_cm24_drop_for_teardown(&r->lease);
    if(result)return failed(r,result);
    r->stage=4;
    if(!context(r)||!vfs_idle())return failed(r,PNINNER_CONTEXT);
    /* Reject any mount outside the observed resource/log/inner-A graph. */
    const uint32_t allowed=(1u<<0)|(1u<<4)|(1u<<7)|(1u<<8)|(1u<<9)|(1u<<10)|(1u<<11);
    for(uint32_t i=0;i<20;i++){
        uint32_t m=MOUNTS+40*i;
        if(word(m+12)&1u){uint32_t n=half(m+20);if(n>=26||!(allowed&(1u<<n)))return failed(r,PNINNER_IDENTITY);}
    }
    result=unmount(r,'L',LOG_OPS);if(result)return failed(r,result);
    result=remove_device(r,"pnlog",0x100812f8,1);if(result)return failed(r,result);
    result=remove_device(r,"pnraw",0x114f9f90,2);if(result)return failed(r,result);
    if(word(0x114fb63c)||word(0x114fb640))return failed(r,PNINNER_IDENTITY);
    const char letters[]={'I','J','H','E'};
    const char *const devices[]={"zfl08","zfl09","zfl07","zfl04"};
    for(uint32_t i=0;i<4;i++){
        uint32_t exists=FN(uint32_t (*)(int32_t),0x1049abe8)(letters[i]-'A');
        if(!exists&&i==0)continue;
        result=unmount(r,letters[i],ZIP_OPS);if(result)return failed(r,result);
        result=remove_device(r,devices[i],0x100821f8,4u<<i);if(result)return failed(r,result);
    }
    result=unmount(r,'K',DAF_OPS);if(result)return failed(r,result);
    result=remove_device(r,"dfa00",0x100ad604,64);if(result)return failed(r,result);
    result=remove_device(r,"dfa",0x100ad604,128);if(result)return failed(r,result);
    r->stage=5;
    result=pnfs_cm24_sync(&r->sync);if(result)return failed(r,result);
    result=unmount(r,'A',A_OPS);if(result)return failed(r,result);
    /* The original runtime's exact native fx callbacks are supplied at build
     * time from its pinned gateway ELF; both registered aliases must close. */
    result=remove_device(r,"fx000",PNRET_FX_CLOSE,256);if(result)return failed(r,result);
    result=remove_device(r,"fx0",PNRET_FX_CLOSE,512);if(result)return failed(r,result);
    if(word(0x11415f24)||!vfs_idle())return failed(r,PNINNER_IDENTITY);
    for(uint32_t i=0;i<20;i++)if(word(MOUNTS+40*i+12)&1u)return failed(r,PNINNER_IDENTITY);
    r->stage=6;r->result=0;return 0;
}

__attribute__((noinline,noreturn)) void pnret_cm24_inner_complete(void){
    /* Diagnostic stop marker. This is not a reboot and cannot return to UI. */
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0":::"r0","memory");
    for(;;)__asm__ volatile("nop");
}
__attribute__((noinline,noreturn)) void pnret_cm24_inner_failed(void){
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0":::"r0","memory");
    for(;;)__asm__ volatile("nop");
}
__attribute__((section(".text.entry"),noreturn)) void pnret_cm24_inner_probe(void){
    struct pnret_cm24_inner_receipt *r=&pnret_cm24_inner_receipt;
    if(pnret_cm24_inner_quiesce(r)||pnret_cm24_inner_sync(r)||pnret_cm24_inner_detach(r))
        pnret_cm24_inner_failed();
#if PNRET_OUTER_RETURN
    FN(void (*)(void),0x116c3000)();
    pnret_cm24_inner_failed();
#else
    pnret_cm24_inner_complete();
#endif
}
