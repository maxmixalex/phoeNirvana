/* SPDX-License-Identifier: MIT */
#include "pn_guest_64.h"
#include "cm24_oom_probe.h"
#include "cm24_save_publish.h"
#include "cm24_temp_owner.h"
#define FN(t,a) ((t)(uintptr_t)(a))
#define PSMEM 0x11482568u
#define PART_BASE 0x1131bbd8u
extern char __pnmp_expected_lr[],__pnmp_pnv_controls[],__pnmp_trigger_attempt[],__pnmp_final_pressure_wrapper[];
volatile struct pnmp_state pnmp_cm24;
_Static_assert(sizeof(struct pnmp_record)==32,"pressure record ABI");
_Static_assert(sizeof(struct pnmp_state)==252,"pressure state ABI");
void *memset(void *p,int value,uint32_t bytes){
    uint8_t *q=p;for(uint32_t i=0;i<bytes;i++)q[i]=(uint8_t)value;return p;
}
static uint32_t word(uint32_t a){return *(volatile uint32_t *)(uintptr_t)a;}
static int ram(uint32_t a,uint32_t n){return !(a&3u)&&n<=0x2000000u&&a>=0x10000000u&&a<=0x12000000u-n;}
static uint32_t cpsr(void){uint32_t v;__asm__ volatile("mrs %0,cpsr":"=r"(v));return v;}
static uint32_t current(void){return FN(uint32_t (*)(void),PNG_CURRENT_TASK)();}
static int normal(void){uint32_t s=cpsr();return ((s&31u)==0x13u||(s&31u)==0x1fu)&&!(s&0xc0u);}
static uint32_t errno_value(void){int32_t *p=FN(int32_t *(*)(void),PNG_ERRNO_ADDR)();return p?(uint32_t)*p:0;}
static uint32_t final_wrapper(void){
    uint32_t v=(uint32_t)(uintptr_t)__pnmp_final_pressure_wrapper;
    /* This linker value may be zero; do not assume a C object's address is nonzero. */
    __asm__ volatile("":"+r"(v));return v;
}
__attribute__((noinline,noreturn)) void pnmp_terminal(void){for(;;)__asm__ volatile("nop");}
static void fault(uint32_t reason) __attribute__((noreturn));
static void fault(uint32_t reason){pnmp_cm24.fault=reason;pnmp_cm24.stage=255;pnmp_terminal();}
/* A read-only PART walk. 104214d8 is deliberately NOT called: it frees. */
static int part_free(uint32_t d,uint32_t pointer){
    if(!ram(d,88)||word(d+12)!=0x50415254u)return -1;
    uint32_t base=word(d+24),bytes=word(d+28),item=word(d+32),count=word(d+36),a=word(d+44),found=0;
    if(!ram(base,bytes)||!item||item>0x10000u||count>65536u)return -1;
    for(uint32_t n=0;n<count;n++){
        if(!ram(a,8)||a<base||a>base+bytes-8||word(a+4)!=d)return -1;
        if(a+8==pointer)found=1;
        a=word(a);
    }
    return a?-1:(int)found;
}
static int registered(uint32_t owner){
    uint32_t count=word(0x11486a5cu),head=word(0x11486a68u),a=head,found=0;
    if(!count||count>81u)return 0;
    for(uint32_t n=0;n<count;n++){
        if(!ram(a,68)||word(a+20)!=0x44594e41u)return 0;
        uint32_t prev=word(a),next=word(a+4);
        if(!ram(prev,68)||!ram(next,68)||word(prev+4)!=a||word(next)!=a)return 0;
        if(a==owner)found=1;
        a=next;
        if(a==head&&n+1!=count)return 0;
    }
    return a==head&&found;
}
static int describe(uint32_t pointer,uint32_t request,struct pnmp_record *r){
    if(!ram(pointer,request)||!request)return 0;
    for(uint32_t i=0;i<6;i++){
        uint32_t d=i<5?PART_BASE+i*88u:0x1148263cu,base=word(d+24),bytes=word(d+28),item=word(d+32);
        if(pointer<base+8u||pointer>=base+bytes)continue;
        if(!ram(base,bytes)||word(d+12)!=0x50415254u||word(pointer-4)!=d||word(pointer-8)||
           item<request||pointer>base+bytes-item||part_free(d,pointer)!=0)return 0;
        uint32_t offset=pointer-base-8u,step=((item+3u)&~3u)+8u;
        for(uint32_t n=0;offset&&n<65536u;n++){if(offset<step)return 0;offset-=step;}
        if(offset)return 0;
        r->kind=1;r->owner=d;r->extent=item;return 1;
    }
    if(!ram(pointer-16u,16))return 0;
    uint32_t h=pointer-16u,d=word(h+12),next=word(h),prev=word(h+4);
    if(!registered(d))return 0;
    uint32_t base=word(d+32),bytes=word(d+36);
    if(!ram(base,bytes)||h<base||h>base+bytes-16u||word(h+8)||
       next<pointer+request||next>base+bytes-16u||!ram(next,16)||word(next+4)!=h||
       !ram(prev,16)||prev<base||prev>base+bytes-16u||word(prev)!=h)return 0;
    uint32_t controls=(uint32_t)(uintptr_t)__pnmp_pnv_controls;
    r->kind=d==PSMEM?2u:4u;
    for(uint32_t i=0;i<74u;i++)if(d==controls+i*68u)r->kind=3;
    r->owner=d;r->extent=next-pointer;return 1;
}
static int freed(const struct pnmp_record *r){
    if(r->kind==1)return part_free(r->owner,r->pointer)==1;
    uint32_t d=r->owner;
    if(!registered(d))return 0;
    uint32_t base=word(d+32),bytes=word(d+36),head=word(d+52),a=head,found=0,sum=0;
    if(!ram(base,bytes))return 0;
    for(uint32_t n=0;n<65536u;n++){
        if(!ram(a,24)||a<base||a>base+bytes-24u||word(a+12)!=d||word(a+8)>1u)return 0;
        uint32_t next=word(a+16),prev=word(a+20),end=word(a);
        if(!ram(next,24)||!ram(prev,24)||word(next+20)!=a||word(prev+16)!=a)return 0;
        if(word(a+8)){
            if(end<a+16u||end>base+bytes)return 0;
            sum+=end-a-16u;
            if(a+16u<=r->pointer&&r->pointer+r->requested<=end)found=1;
        }
        a=next;
        if(a==head)return found&&sum==word(d+44);
    }
    return 0;
}
static void release(struct pnmp_record *r){
    struct pnmp_record now={0};
    if(!normal()||current()!=pnmp_cm24.task||!describe(r->pointer,r->requested,&now)||
       now.kind!=r->kind||now.owner!=r->owner||now.extent!=r->extent)fault(6);
    r->free_called=1;
    FN(void (*)(void *),PNG_FREE)((void *)(uintptr_t)r->pointer);
    r->free_returned=1;
    if(!freed(r))fault(7);
    r->free_verified=1;
}
__attribute__((noinline)) void pnmp_original_return_observed(void *p){__asm__ volatile(""::"r"(p):"memory");}
__attribute__((noinline)) void pnmp_before_ledger_release(void){__asm__ volatile("":::"memory");}
__attribute__((noinline)) void pnmp_after_ledger_release(void){__asm__ volatile("":::"memory");}
/* The final phase must exhaust the same reclaim/retry path used by the checked
 * serializer. A low-level NULL alone says nothing about the wrapper result. */
__attribute__((noinline)) void *pnmp_pressure_allocate(uint32_t phase,uint32_t request){
    if(phase==5u&&final_wrapper())
        return FN(void *(*)(uint32_t),0x103292e0u)(request);
    return FN(void *(*)(uint32_t),PNG_MALLOC)(request);
}
__attribute__((section(".text.entry"))) void *pnmp_archive_allocate(uint32_t request){
    uint32_t lr=(uint32_t)(uintptr_t)__builtin_return_address(0);
    if(!normal()||request!=52u||lr!=(uint32_t)(uintptr_t)__pnmp_expected_lr||
       !pnsp_cm24.busy||pnsp_cm24.stage!=4||!pnsp_cm24.attempt||!pnsp_cm24.task||
       current()!=pnsp_cm24.task||pnsp_cm24.lease.active||
       pnsp_cm24.logger.state!=4||!pnft_cm24.active||pnft_cm24.phase!=PNFT_HELD||
       pnft_cm24.owner!=pnsp_cm24.task)fault(1);
    if(pnmp_cm24.magic){
        if(pnmp_cm24.magic!=0x504d4f50u||pnmp_cm24.stage!=8||pnmp_cm24.fault)fault(2);
        ++pnmp_cm24.bypass_calls;
        return FN(void *(*)(uint32_t),0x103292e0u)(request);
    }
    uint32_t trigger=(uint32_t)(uintptr_t)__pnmp_trigger_attempt;
    if(pnsp_cm24.attempt<trigger){
        ++pnmp_cm24.bypass_calls;
        return FN(void *(*)(uint32_t),0x103292e0u)(request);
    }
    if(pnsp_cm24.attempt!=trigger)fault(9);
    pnmp_cm24.magic=0x504d4f50u;pnmp_cm24.stage=1;pnmp_cm24.task=current();
    pnmp_cm24.cpsr=cpsr();pnmp_cm24.caller_lr=lr;pnmp_cm24.default_pool=word(0x11330390u);
    pnmp_cm24.pool_count_before=word(0x11486a5cu);
    if(pnmp_cm24.default_pool!=PSMEM)fault(3);
    if(final_wrapper()&&word(0x11406e3cu)!=0x10068288u)fault(10);
    struct pnmp_record *records=FN(void *(*)(uint32_t),PNG_MALLOC)(PNMP_LEDGER_BYTES);
    pnmp_cm24.ledger=(uint32_t)(uintptr_t)records;
    if(!records)fault(4);
    struct pnmp_record ledger={0};ledger.pointer=pnmp_cm24.ledger;ledger.requested=PNMP_LEDGER_BYTES;
    if(!describe(ledger.pointer,ledger.requested,&ledger))fault(5);
    pnmp_cm24.ledger_record=ledger;
    static const uint32_t sizes[6]={524288u,65536u,8192u,1024u,128u,52u};
    pnmp_cm24.stage=2;
    for(uint32_t phase=0;phase<6u;phase++){
        pnmp_cm24.current_phase=phase;pnmp_cm24.phases[phase].request=sizes[phase];
        while(pnmp_cm24.record_count<PNMP_CAPACITY){
            ++pnmp_cm24.phases[phase].calls;
            uint32_t pointer=(uint32_t)(uintptr_t)pnmp_pressure_allocate(phase,sizes[phase]);
            if(!pointer){pnmp_cm24.phases[phase].native_NULL=1;pnmp_cm24.phases[phase].errno_value=errno_value();break;}
            uint32_t index=pnmp_cm24.record_count;pnmp_cm24.current_index=index;
            records[index]=(struct pnmp_record){.pointer=pointer,.requested=sizes[phase]};
            ++pnmp_cm24.record_count;++pnmp_cm24.phases[phase].allocated;pnmp_cm24.pressure_bytes+=sizes[phase];
            if(!describe(pointer,sizes[phase],&records[index]))fault(5);
            uint32_t end=pointer+sizes[phase];
            if(pointer<ledger.pointer+ledger.requested&&ledger.pointer<end)fault(8);
            for(uint32_t i=0;i<index;i++)
                if(pointer<records[i].pointer+records[i].requested&&records[i].pointer<end)fault(8);
        }
        if(pnmp_cm24.record_count==PNMP_CAPACITY){pnmp_cm24.bound_reached=1;break;}
    }
    pnmp_cm24.stage=3;pnmp_cm24.original_request=request;pnmp_cm24.original_called=1;
    /* Original 52-byte request, reclaim callback, logging and return execute
     * without substitutions. Pressure may fail to induce NULL; record it. */
    void *result=FN(void *(*)(uint32_t),0x103292e0u)(request);
    pnmp_cm24.original_result=(uint32_t)(uintptr_t)result;pnmp_cm24.original_returned=1;
    pnmp_cm24.original_errno=errno_value();pnmp_cm24.stage=4;
    pnmp_original_return_observed(result);
    pnmp_cm24.stage=5;
    for(uint32_t i=pnmp_cm24.record_count;i;i--){
        pnmp_cm24.current_index=i-1;release(&records[i-1]);
        ++pnmp_cm24.release_count;++pnmp_cm24.verified_release_count;
    }
    /* Natural observer stop: all pressure rows remain in a real, still-owned
     * ledger. A continuation must then execute the real ledger free below. */
    pnmp_cm24.stage=6;pnmp_before_ledger_release();
    pnmp_cm24.ledger_free_called=1;release(&ledger);
    pnmp_cm24.ledger_record=ledger;pnmp_cm24.ledger_free_returned=1;pnmp_cm24.ledger_free_verified=1;
    pnmp_cm24.stage=7;pnmp_after_ledger_release();
    pnmp_cm24.stage=8;return result;
}
