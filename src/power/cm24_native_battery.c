/* SPDX-License-Identifier: MIT
 * Exact CM-C CAS32 / original CM24 6.4 battery command adapter.
 * Native ADC0 performs ten conversions and its existing calibration. VBUS
 * never overrides a low, critical, unknown or failed observation.
 * This remains opt-in until the complete module is qualified in ordinary use. */
#include "cm24_native_battery.h"
#include "../nest/pn_nest.h"
#define FN(type,address) ((type)(uintptr_t)(address))
#define DEVICE 0x10c58410u
#define STATE 0x114fb658u
#define SEMAPHORE 0x113f7068u
volatile struct pncm_power_sample pncm_power_last;
static uint32_t word(uint32_t a){return *(volatile const uint32_t *)(uintptr_t)a;}
static uint32_t crc(uint32_t a,uint32_t n){
    const volatile uint8_t *p=(const volatile uint8_t *)(uintptr_t)a;
    uint32_t c=~0u;while(n--){c^=*p++;for(unsigned i=0;i<8;i++)c=(c>>1)^(0xedb88320u&-(c&1u));}return ~c;
}
static int identity(void){
    static const uint32_t code[][3]={
        {0x10074aa8u,0x1a8u,0xa62374dcu},{0x10074fb0u,0x1cu,0x04960419u},
        {0x100754b0u,0x50u,0x7ab34f54u},{0x103a3c68u,0x28u,0xad067f46u},
        {0x114fa9ccu,0x53cu,0x590dbf83u}};
    if(word(0x900a0000u)!=0x10000101u||word(0x113cc0d0u)!=DEVICE||
       word(DEVICE+8)!=0x114fa9f4u||word(DEVICE+12)!=1||word(DEVICE+16)||
       word(DEVICE+0x40)!=DEVICE||word(DEVICE+0x44)!=0x494f4452u||
       word(DEVICE+0x48)!=0x10074aa8u||word(DEVICE+0x64)!=4||
       word(DEVICE+0x70)!=0x114fadacu||word(DEVICE+0x74))return 0;
    for(unsigned i=0;i<sizeof code/sizeof code[0];i++)
        if(crc(code[i][0],code[i][1])!=code[i][2])return 0;
    return 1;
}
enum pncm_power_state pncm_power_classify(uint32_t mv,uint32_t raw,
    uint32_t low,uint32_t count,uint32_t index){
    if(raw>1023u||mv>5000u||count>8u||index>6u)return PNCM_POWER_UNKNOWN;
    if(mv<3400u)return PNCM_POWER_CRITICAL;
    if(mv<3650u||low||(count==8u&&index>=4u))return PNCM_POWER_LOW;
    return PNCM_POWER_NORMAL;
}
int pnnest_cm24_power_poll(void){
    /* Nest owns a no-preemption namespace lease. Never suspend waiting for
     * the existing voltage semaphore, and never release that namespace. */
    uint32_t packet[10]={0x3eau,0,~0u,1u,0,0,0,0,0,0};
    uint32_t errors,before,after,raw,mv,valid;
    int32_t rc,release;
    ++pncm_power_last.attempts;pncm_power_last.state=PNCM_POWER_UNKNOWN;
    pncm_power_last.raw=~0u;pncm_power_last.millivolts=~0u;
    pncm_power_last.dispatch_status=-1;pncm_power_last.operation_status=-1;
    pncm_power_last.semaphore_status=-1;
    if(!identity())return PNNEST_LOW_BATTERY;
    rc=FN(int32_t (*)(uint32_t,uint32_t),0x103a7aacu)(SEMAPHORE,0u);
    pncm_power_last.semaphore_status=rc;
    if(rc){pncm_power_last.state=PNCM_POWER_BUSY;return PNNEST_LOW_BATTERY;}
    before=word(STATE+0x40);errors=word(STATE+0x3c);
    pncm_power_last.conversions_before=before;
    rc=FN(int32_t (*)(uint32_t,uint32_t *),0x100754b0u)(DEVICE,packet);
    after=word(STATE+0x40);raw=word(STATE+0x4c);mv=packet[3];
    valid=rc==0&&packet[0]==0x3eau&&packet[2]==0&&word(STATE)==1&&
        (uint32_t)(after-before)==10u&&word(STATE+0x3c)==errors&&
        word(STATE+0x44)==1u&&word(STATE+0x48)==0u&&word(STATE+0x50)==mv;
    release=FN(int32_t (*)(uint32_t),0x103a7964u)(SEMAPHORE);
    pncm_power_last.conversions_after=after;pncm_power_last.raw=raw;
    pncm_power_last.millivolts=mv;pncm_power_last.dispatch_status=rc;
    pncm_power_last.operation_status=(int32_t)packet[2];
    pncm_power_last.semaphore_status=release;
    if(release)return PNNEST_IO; /* uncertain native semaphore ownership */
    if(!valid)return PNNEST_LOW_BATTERY;
    pncm_power_last.state=pncm_power_classify(mv,raw,
        *(volatile const uint8_t *)(uintptr_t)0x113f6d6cu,
        word(0x113f6d94u),*(volatile const uint8_t *)(uintptr_t)0x113f6d98u);
    return pncm_power_last.state==PNCM_POWER_NORMAL?PNNEST_OK:PNNEST_LOW_BATTERY;
}
