/* SPDX-License-Identifier: MIT */
#include "pn_cm_power_adapter.h"
struct pn_cm_power_state pn_cm_power_state;
extern unsigned char __power_stack_bottom[],__power_stack_top[];
static int private_stack(void){
    uint32_t sp;__asm__ volatile("mov %0,sp":"=r"(sp));
    const volatile uint32_t *guard=(const void *)__power_stack_bottom;
    return sp>=(uintptr_t)__power_stack_bottom+8u&&sp<=(uintptr_t)__power_stack_top-8u&&
        guard[0]==0x5354414bu&&guard[1]==~0x5354414bu;
}
static int read_memory(void *unused,uint32_t a,void *out,uint32_t n){
    (void)unused;unsigned char *d=out;const volatile unsigned char *s=(const void *)(uintptr_t)a;
    /* All native borrow words are aligned. Preserve MMIO access width. */
    if(!(a&3u)&&!(n&3u)){
        for(uint32_t i=0;i<n;i+=4){uint32_t v=*(const volatile uint32_t *)(uintptr_t)(a+i);
            d[i]=(unsigned char)v;d[i+1]=(unsigned char)(v>>8);
            d[i+2]=(unsigned char)(v>>16);d[i+3]=(unsigned char)(v>>24);}
    }else{for(uint32_t i=0;i<n;i++)d[i]=s[i];}
    return 1;
}
static int write_memory(void *unused,uint32_t a,const void *in,uint32_t n){
    (void)unused;const unsigned char *s=in;volatile unsigned char *d=(void *)(uintptr_t)a;
    for(uint32_t i=0;i<n;i++)d[i]=s[i];
    return 1;
}
static int publish(void *unused,uint32_t a,uint32_t n){
    (void)unused;(void)a;(void)n;uint32_t zero=0;
    __asm__ volatile("1: mrc p15,0,pc,c7,c10,3\n\tbne 1b\n\t"
        "mcr p15,0,%0,c7,c10,4\n\tmcr p15,0,%0,c7,c5,0"::"r"(zero):"cc","memory");return 1;
}
static int read_word(void *unused,uint32_t a,uint32_t *v){
    (void)unused;*v=*(volatile uint32_t *)(uintptr_t)a;return 1;
}
static int write_word(void *unused,uint32_t a,uint32_t v){
    (void)unused;*(volatile uint32_t *)(uintptr_t)a=v;return 1;
}
static const struct pn_cm_power_memory memory={0,read_memory,write_memory,publish};
static const struct pn_cm_power_bus bus={0,read_word,write_word};
int pn_cm_power_capture(const struct pn_platform_identity *p,uint32_t t0,uint32_t t1){
    uint32_t cpsr,control;__asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    if((uintptr_t)p!=0xa400fca0u||(cpsr&0xc0u)!=0xc0u||(control&5u))return 0;
    return pn_cm_adapter_capture(&pn_cm_power_state,p,t0,t1);
}
int pn_cm_power_enter(uint32_t command){
    if(command!=0x10u||!private_stack()){
        pn_cm_power_state.last_error=PN_CM_ADAPTER_STATE;
        *(volatile uint32_t *)0x90030000u=0;return PN_CM_ADAPTER_STATE;
    }
    if(!pn_platform_identity_valid(&pn_cm_power_state.identity)||
       !pn_power_product(pn_cm_power_state.identity.product)){
        pn_cm_power_state.last_error=PN_CM_ADAPTER_IDENTITY;
        *(volatile uint32_t *)0x90030000u=0;return PN_CM_ADAPTER_IDENTITY;
    }
    struct pn_cm_power_preconditions p;
    __asm__ volatile("mrs %0,cpsr":"=r"(p.cpsr));
    __asm__ volatile("mrc p15,0,%0,c2,c0,0":"=r"(p.ttbr));
    p.asic=*(volatile uint32_t *)0x900a0000u&0x00ffffffu;
    p.dma_enabled=*(volatile uint32_t *)0xbc00001cu;
    p.lcd_control=*(volatile uint32_t *)0xc0000018u;
    p.product=pn_cm_power_state.identity.product;
    p.ram_bytes=pn_cm_power_state.identity.ram_profile_bytes;
    int rc=pn_cm_adapter_prepare(&pn_cm_power_state,&memory,&bus,&p);
    if(rc){
        /* The native caller has already published its fastboot header and
         * does not clear it on a rejected final PMU call. Revoke that header
         * before returning to its ordinary quiesce unwind. No context is
         * resumed and no pending interrupt is cleared. */
        *(volatile uint32_t *)0x90030000u=0;
        if(!pn_cm_adapter_cancel(&pn_cm_power_state,rc))for(;;)__asm__ volatile("nop");
        return rc;
    }
    if(!private_stack()){
        pn_cm_power_state.last_error=PN_CM_POWER_ROLLBACK;
        *(volatile uint32_t *)0x90030000u=0;
        for(;;)__asm__ volatile("nop");
    }
    ((void (*)(void))(uintptr_t)pn_cm_power_state.borrowed.entry)();
    /* Exact leaf continues through ROM, not its C caller. */
    pn_cm_power_state.last_error=PN_CM_ADAPTER_STATE;for(;;)__asm__ volatile("nop");
}
void pn_cm_power_restore(void){
    if(pn_cm_adapter_restore(&pn_cm_power_state,&bus))for(;;)__asm__ volatile("nop");
}
void pn_cm_power_resume_devices_c(int native_result,uint32_t entry_sp,uint32_t entry_lr){
    uint32_t phase=pn_cm_power_state.phase,cpsr,masked;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    masked=cpsr|0xc0u;
    __asm__ volatile("msr cpsr_c,%0"::"r"(masked):"cc","memory");
    int rc=PN_CM_ADAPTER_STATE;
    if((cpsr&0x3fu)!=0x13u||entry_lr!=0x101075f4u)goto failed;
    if(phase==PN_CM_ADAPTER_READY){
        /* The assembly boundary checks the complete TCB stack interval and
         * all 240 bytes of call-chain headroom before its first stack write.
         * This branch is only the native pre-finalizer -1 return; do not use
         * the previous finalizer's saved SP as evidence for this attempt. */
        if(native_result!=-1||
           *(const volatile uint32_t *)(uintptr_t)(entry_sp+4u)!=0x10105e9cu||
           !pn_cm_adapter_cancel(&pn_cm_power_state,PN_CM_ADAPTER_NATIVE_REJECT))goto failed;
    }else{
        uint32_t saved_sp=*(const volatile uint32_t *)((uintptr_t)__power_stack_top-8u);
        if((phase!=PN_CM_ADAPTER_QUERY_CHECKED&&phase!=PN_CM_ADAPTER_CANCEL_PENDING)||
           entry_sp!=saved_sp+0x30u)goto failed;
    }
    rc=pn_cm_adapter_resume_irqs(&pn_cm_power_state,&bus);
    if(rc){
failed: pn_cm_power_state.last_error=rc;
        *(volatile uint32_t *)0x90030000u=0;
        for(;;)__asm__ volatile("nop");
    }
    __asm__ volatile("msr cpsr_c,%0"::"r"(cpsr):"cc","memory");
}
int pn_cm_power_wake_query_c(uint32_t phase){
    uint32_t cpsr,masked;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));masked=cpsr|0xc0u;
    __asm__ volatile("msr cpsr_c,%0"::"r"(masked):"cc","memory");
    /* Exact CM Boot1 reads PMU+8 before W1C and stores it here. The original
     * CM callback preserves this word across the five SRAM restores. */
    uint32_t reason=(pn_cm_power_state.phase==PN_CM_ADAPTER_CANCEL_PENDING||
        pn_cm_power_state.phase==PN_CM_ADAPTER_CANCEL_UNWOUND)?0:
        *(const volatile uint32_t *)0xa4012eecu;
    int rc=pn_cm_adapter_wake_query(&pn_cm_power_state,reason,phase);
    if(rc<0){
        *(volatile uint32_t *)0x90030000u=0;
        for(;;)__asm__ volatile("nop");
    }
    __asm__ volatile("msr cpsr_c,%0"::"r"(cpsr):"cc","memory");
    return rc;
}
