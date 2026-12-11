/* Component adapters: real ARM loads/stores over declared mapped fixtures.
 * publish_code records the request; this adapter does not claim cache proof. */
#include "pn_cm_power_borrow.h"
struct controls { uint32_t writes,publishes,fail_write,fail_publish,corrupt_write,permanent_fail; } cm_component_control;
static int read_memory(void *ctx,uint32_t address,void *target,uint32_t bytes){
    (void)ctx;
    if(!((address>=0x10000000u&&address+bytes>=address&&address+bytes<=0x12000000u)||
         (address>=0xa4000000u&&address+bytes>=address&&address+bytes<=0xa4020000u)||
         (address>=0x90030000u&&address+bytes>=address&&address+bytes<=0x90030100u)||
         (address==0x900b0000u&&bytes==4)))return 0;
    for(uint32_t i=0;i<bytes;i++)((unsigned char *)target)[i]=((volatile unsigned char *)address)[i];
    return 1;
}
static int write_memory(void *ctx,uint32_t address,const void *source,uint32_t bytes){
    (void)ctx;uint32_t n=++cm_component_control.writes;
    if(address<PN_CM_POWER_WINDOW||address+bytes<address||address+bytes>PN_CM_POWER_WINDOW+PN_CM_POWER_WINDOW_BYTES)return 0;
    if(n==cm_component_control.fail_write||(cm_component_control.permanent_fail&&n>=cm_component_control.permanent_fail))return 0;
    for(uint32_t i=0;i<bytes;i++)((volatile unsigned char *)address)[i]=((const unsigned char *)source)[i];
    if(n==cm_component_control.corrupt_write)*(volatile unsigned char *)address^=1;
    return 1;
}
static int publish(void *ctx,uint32_t address,uint32_t bytes){
    (void)ctx;if(address!=PN_CM_POWER_WINDOW||(bytes!=1004&&bytes!=PN_CM_POWER_WINDOW_BYTES))return 0;
    return ++cm_component_control.publishes!=cm_component_control.fail_publish;
}
int cm_component_entry(const struct pn_cm_power_preconditions *p,struct pn_cm_power_borrowed *result){
    const struct pn_cm_power_memory memory={0,read_memory,write_memory,publish};
    return pn_cm_power_borrow(&memory,p,result);
}
